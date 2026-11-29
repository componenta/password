<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use Componenta\Stdlib\Exception\PasswordStrengthEstimationException;
use Componenta\Stdlib\Internal\PasswordInput;
use InvalidArgumentException;
use SensitiveParameter;
use Throwable;
use ZxcvbnPhp\Zxcvbn;

final readonly class ZxcvbnPasswordStrengthEstimator implements PasswordStrengthEstimatorInterface
{
    /** @throws PasswordStrengthEstimationException */
    public function __construct()
    {
        try {
            $available = class_exists(Zxcvbn::class);
        } catch (Throwable) {
            throw new PasswordStrengthEstimationException('Could not load the password strength estimator.');
        }

        if (!$available) {
            throw new PasswordStrengthEstimationException('Install bjeavons/zxcvbn-php ^1.4.2 to use this estimator.');
        }
        if (!function_exists('mb_internal_encoding')) {
            throw new PasswordStrengthEstimationException('The estimator requires mbstring or its compatible polyfill.');
        }
    }

    /**
     * @throws InvalidArgumentException
     * @throws PasswordStrengthEstimationException
     */
    #[\Override]
    public function estimate(
        #[SensitiveParameter] string $password,
        #[SensitiveParameter] array $context = [],
    ): PasswordStrength {
        $context = PasswordInput::snapshotContext($context);

        if (strlen($password) > 512 || str_contains($password, "\0")
            || ($length = PasswordInput::length($password)) === false || $length > 128) {
            throw new InvalidArgumentException('Unsupported password input for strength estimation.');
        }

        if ($length === 0) {
            return PasswordStrength::VeryWeak;
        }

        // Upstream uses mb_* functions without explicit encodings. Do not mutate
        // global encoding or silently compute an estimate with a different encoding.
        if (strtoupper(mb_internal_encoding()) !== 'UTF-8') {
            throw new PasswordStrengthEstimationException('The estimator requires UTF-8 mbstring encoding.');
        }

        // A warning/notice from the upstream matcher can mean that it skipped
        // part of the analysis. Fail closed instead of returning a partial score.
        // The call is synchronous; restore the caller's error handler on every path.
        set_error_handler(
            static function (int $severity, #[SensitiveParameter] string $message): never {
                throw new PasswordStrengthEstimationException('Password strength estimation failed.');
            },
            E_WARNING | E_NOTICE | E_USER_WARNING | E_USER_NOTICE,
        );

        try {
            // Upstream Scorer keeps the password and match objects as state.
            // Use a new engine per call; never keep it or its result on this service.
            $result = (new Zxcvbn())->passwordStrength($password, $context);
            $score = $result['score'] ?? null;
            if (is_int($score) && ($strength = PasswordStrength::tryFrom($score)) !== null) {
                return $strength;
            }
        } catch (Throwable) {
            // The original exception/trace can contain password or context.
        } finally {
            restore_error_handler();
        }

        throw new PasswordStrengthEstimationException('Password strength estimation failed.');
    }
}
