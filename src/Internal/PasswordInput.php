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
     * @return list<string> Independently owned, validated values.
     * @throws InvalidArgumentException
     */
    public static function snapshotContext(#[SensitiveParameter] array $context): array
    {
        if (!array_is_list($context) || count($context) > 64) {
            throw new InvalidArgumentException('Password context must be a list of at most 64 strings.');
        }

        $total = 0;
        $snapshot = [];
        foreach ($context as $value) {
            if (!is_string($value) || strlen($value) > 512
                || ($total += strlen($value)) > 4096
                || str_contains($value, "\0") || self::length($value) === false) {
                throw new InvalidArgumentException('Invalid password context.');
            }
            $snapshot[] = $value;
        }

        return $snapshot;
    }
}
