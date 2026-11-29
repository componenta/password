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
        if (!class_exists(Zxcvbn::class)) {
            throw new PasswordStrengthEstimationException('Install bjeavons/zxcvbn-php ^1.4.2 to use this estimator.');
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
        PasswordInput::assertContext($context);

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
        }

        throw new PasswordStrengthEstimationException('Password strength estimation failed.');
    }
}
