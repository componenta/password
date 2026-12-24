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
        if (!function_exists('mb_internal_encoding') || !function_exists('mb_detect_order')) {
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

        if (!function_exists('set_error_handler') || !function_exists('restore_error_handler')) {
            throw new PasswordStrengthEstimationException('The estimator requires PHP error handler support.');
        }

        // Any catchable diagnostic from upstream may contain secret input or
        // indicate incomplete analysis. Do not forward it or return a partial score.
        // The call is synchronous; restore the caller's error handler on every path.
        set_error_handler(
            static function (int $severity, #[SensitiveParameter] string $message): never {
                throw new PasswordStrengthEstimationException('Password strength estimation failed.');
            },
            E_ALL,
        );

        try {
            self::assertEnvironment();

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
        } finally {
            restore_error_handler();
        }
    }

    private static function assertEnvironment(): void
    {
        // Upstream uses implicit mbstring encoding and auto-detection in its
        // reverse dictionary matcher. Do not change the application's settings.
        if (!in_array(strtoupper(mb_internal_encoding()), ['UTF-8', 'UTF8'], true)) {
            throw new PasswordStrengthEstimationException('The estimator requires UTF-8 mbstring encoding.');
        }

        self::assertDetectionOrder(mb_detect_order());

        // Some upstream matchers conflate PCRE errors with no matches. Require
        // at least PHP's default limits and values representable by PCRE2's
        // uint32_t limit setters, which otherwise truncate oversized PHP integers.
        $backtrack = ini_get('pcre.backtrack_limit');
        $recursion = ini_get('pcre.recursion_limit');
        $backtrack = $backtrack === false ? 0 : ini_parse_quantity($backtrack);
        $recursion = $recursion === false ? 0 : ini_parse_quantity($recursion);
        if ($backtrack < 1000000 || $backtrack > 0xffffffff
            || $recursion < 100000 || $recursion > 0xffffffff) {
            throw new PasswordStrengthEstimationException('The estimator requires PHP PCRE limits between their defaults and 4294967295.');
        }
    }

    private static function assertDetectionOrder(mixed $order): void
    {
        if (!is_array($order) || $order === []) {
            throw new PasswordStrengthEstimationException('The estimator requires ASCII/UTF-8 encoding detection.');
        }
        foreach ($order as $encoding) {
            if (!is_string($encoding) || !in_array(strtoupper($encoding), ['ASCII', 'UTF-8', 'UTF8'], true)) {
                throw new PasswordStrengthEstimationException('The estimator requires ASCII/UTF-8 encoding detection.');
            }
        }
    }
}
