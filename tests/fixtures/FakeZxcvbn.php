<?php

declare(strict_types=1);

namespace ZxcvbnPhp;

// Loaded only by the isolated estimator-boundary fixture.
final class Zxcvbn
{
    public static array $response = ['score' => 0];
    public static string $mode = 'return';
    public static int $calls = 0;

    public function passwordStrength(string $password, array $context): array
    {
        ++self::$calls;
        if (self::$mode === 'throw') {
            throw new \RuntimeException($password . implode('', $context));
        }
        if (self::$mode === 'warn') {
            trigger_error($password, E_USER_WARNING);
        }
        if (self::$mode === 'notice') {
            trigger_error(implode('', $context), E_USER_NOTICE);
        }
        if (self::$mode === 'deprecated') {
            trigger_error($password, E_USER_DEPRECATED);
        }
        if (self::$mode === 'suppressed') {
            @trigger_error($password, E_USER_WARNING);
        }
        $context[0] = 'changed';
        return self::$response;
    }
}
