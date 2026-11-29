<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Internal;

use InvalidArgumentException;
use SensitiveParameter;

/** @internal Shared input limits, not a public extension point. */
final class PasswordInput
{
    /**
     * @return int|false Code-point count or false for invalid UTF-8.
     */
    public static function length(#[SensitiveParameter] string $password): int|false
    {
        return preg_match_all('/./us', $password);
    }

    /**
     * @param array<mixed> $context
     * @throws InvalidArgumentException
     */
    public static function assertContext(#[SensitiveParameter] array $context): void
    {
        if (!array_is_list($context) || count($context) > 64) {
            throw new InvalidArgumentException('Password context must be a list of at most 64 strings.');
        }

        $total = 0;
        foreach ($context as $value) {
            if (!is_string($value) || strlen($value) > 512
                || ($total += strlen($value)) > 4096
                || str_contains($value, "\0") || self::length($value) === false) {
                throw new InvalidArgumentException('Invalid password context.');
            }
        }
    }
}
