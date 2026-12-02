<?php

declare(strict_types=1);

// Standalone test fixture: deliberately does not load Composer or the real vendor.
use Componenta\Stdlib\Exception\PasswordStrengthEstimationException;
use Componenta\Stdlib\Exception\PasswordStrengthEstimationExceptionInterface;
use Componenta\Stdlib\PasswordStrength;
use Componenta\Stdlib\ZxcvbnPasswordStrengthEstimator;
use ZxcvbnPhp\Zxcvbn;

spl_autoload_register(static function (string $class): void {
    $prefix = 'Componenta\\Stdlib\\';
    if (str_starts_with($class, $prefix)) {
        require dirname(__DIR__, 2) . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    }
});

function check(bool $condition, string $label): void
{
    if (!$condition) {
        throw new RuntimeException('Failed: ' . $label);
    }
}

function expectFailure(callable $operation): void
{
    try {
        $operation();
    } catch (PasswordStrengthEstimationExceptionInterface $exception) {
        check($exception instanceof PasswordStrengthEstimationException, 'concrete sanitized exception');
        check($exception->getPrevious() === null, 'no upstream exception');
        check(!str_contains((string) $exception, 'fixture-secret'), 'no password or context in error');
        foreach ($exception->getTrace() as $frame) {
            // Do not stringify arbitrary objects (they may have their own state).
            foreach ($frame['args'] ?? [] as $argument) {
                if (is_string($argument)) {
                    check(!str_contains($argument, 'fixture-secret'), 'no secret string in trace arguments');
                } elseif (is_array($argument)) {
                    check(!in_array('fixture-secret-context', $argument, true), 'no context in trace arguments');
                }
            }
        }
        return;
    }
    throw new RuntimeException('Expected estimator failure.');
}

check(!class_exists(Zxcvbn::class), 'vendor is absent');
expectFailure(static fn () => new ZxcvbnPasswordStrengthEstimator());

// Deliberate upstream autoload failure must not leak the underlying error.
$brokenAutoloader = static function (string $class): void {
    if ($class === Zxcvbn::class) {
        throw new RuntimeException('fixture-secret');
    }
};
spl_autoload_register($brokenAutoloader);
try {
    expectFailure(static fn () => new ZxcvbnPasswordStrengthEstimator());
} finally {
    spl_autoload_unregister($brokenAutoloader);
}

require __DIR__ . '/FakeZxcvbn.php';

if (!function_exists('mb_internal_encoding')) {
    expectFailure(static fn () => new ZxcvbnPasswordStrengthEstimator());

    // Only the adapter boundary is tested here. The real upstream integration
    // is tested separately by Pest with the actual Composer dependency.
    function mb_internal_encoding(): string
    {
        return 'UTF-8';
    }
} else {
    mb_internal_encoding('UTF-8');
}

if (!function_exists('mb_detect_order')) {
    function mb_detect_order(?array $order = null): array|bool
    {
        static $current = ['ASCII', 'UTF-8'];
        if ($order === null) {
            return $current;
        }
        $current = $order;
        return true;
    }
}

// This subprocess owns its configuration; establish a supported baseline.
mb_detect_order(['ASCII', 'UTF-8']);
ini_set('pcre.backtrack_limit', '1000000');
ini_set('pcre.recursion_limit', '100000');

$estimator = new ZxcvbnPasswordStrengthEstimator();
$password = 'fixture-secret-password';
$term = 'fixture-secret-context';
$context = [&$term];
$seen = 0;
$callerHandler = static function () use (&$seen): bool {
    ++$seen;
    return true;
};

if (!function_exists('set_error_handler') || !function_exists('restore_error_handler')) {
    if (function_exists('set_error_handler')) {
        set_error_handler($callerHandler);
    }

    expectFailure(static fn () => $estimator->estimate($password, $context));
    check(Zxcvbn::$calls === 0, 'missing handler support rejected before vendor invocation');
    check($estimator->estimate('') === PasswordStrength::VeryWeak, 'empty input needs no handler');

    if (function_exists('set_error_handler')) {
        trigger_error('caller-warning', E_USER_WARNING);
        check($seen === 1, 'caller error handler remains active');
    }

    echo "estimator boundary checks passed\n";
    exit;
}

set_error_handler($callerHandler);

try {
    foreach ([0, 1, 2, 3, 4] as $score) {
        Zxcvbn::$response = ['score' => $score];
        check($estimator->estimate($password, $context) === PasswordStrength::from($score), 'exact score mapping');
        check($term === 'fixture-secret-context', 'context snapshot');
        $active = set_error_handler(static fn (): bool => true);
        restore_error_handler();
        check($active === $callerHandler, 'handler restored after success');
    }

    foreach ([[], ['score' => '4'], ['score' => -1], ['score' => 5]] as $response) {
        Zxcvbn::$response = $response;
        expectFailure(static fn () => $estimator->estimate($password, $context));
    }

    Zxcvbn::$response = ['score' => 4];
    foreach (['throw', 'warn', 'notice', 'deprecated', 'suppressed'] as $mode) {
        Zxcvbn::$mode = $mode;
        expectFailure(static fn () => $estimator->estimate($password, $context));
        $active = set_error_handler(static fn (): bool => true);
        restore_error_handler();
        check($active === $callerHandler, 'handler restored after failure');
    }

    Zxcvbn::$mode = 'return';
    $calls = Zxcvbn::$calls;
    $previousJit = ini_set('pcre.jit', '0');
    $previousBacktrack = ini_set('pcre.backtrack_limit', '50');
    try {
        // The real repeat matcher uses this regex. PCRE can fail without a
        // warning while a subsequent simple regex succeeds and clears the error.
        $repeated = str_repeat('abcdeFGH12', 12);
        check(preg_match_all('/(.+)\\1+/u', $repeated, $matches) === false, 'repeat match exceeds reduced PCRE limit');
        check(preg_last_error() === PREG_BACKTRACK_LIMIT_ERROR, 'repeat match PCRE error');
        check(preg_match('//u', $repeated) === 1 && preg_last_error() === PREG_NO_ERROR, 'later regex hides the failure');
        expectFailure(static fn () => $estimator->estimate($repeated, $context));
        check(Zxcvbn::$calls === $calls, 'unsafe PCRE configuration is rejected before vendor invocation');
        check(ini_get('pcre.backtrack_limit') === '50', 'backtrack limit unchanged');
        check($estimator->estimate('') === PasswordStrength::VeryWeak, 'empty input needs no vendor invocation');
    } finally {
        ini_set('pcre.backtrack_limit', $previousBacktrack);
        ini_set('pcre.jit', $previousJit);
    }

    $previousRecursion = ini_set('pcre.recursion_limit', '99999');
    try {
        expectFailure(static fn () => $estimator->estimate($password, $context));
        check(Zxcvbn::$calls === $calls, 'reduced recursion limit rejected before vendor invocation');
        check(ini_get('pcre.recursion_limit') === '99999', 'recursion limit unchanged');
    } finally {
        ini_set('pcre.recursion_limit', $previousRecursion);
    }

    if (PHP_INT_SIZE >= 8) {
        $previousJit = ini_set('pcre.jit', '0');
        try {
            foreach (['pcre.backtrack_limit' => PREG_BACKTRACK_LIMIT_ERROR,
                'pcre.recursion_limit' => PREG_RECURSION_LIMIT_ERROR] as $setting => $expectedError) {
                $previousLimit = ini_set($setting, '4294967296');
                try {
                    check(preg_match_all('/(.+)\\1+/u', $repeated, $matches) === false, 'overflowed PCRE limit fails');
                    check(preg_last_error() === $expectedError, 'overflowed limit error code');
                    expectFailure(static fn () => $estimator->estimate($repeated, $context));
                    check(Zxcvbn::$calls === $calls, 'overflowed PCRE limit rejected before vendor invocation');
                    check(ini_get($setting) === '4294967296', 'overflowed setting unchanged');
                } finally {
                    ini_set($setting, $previousLimit);
                }
            }
        } finally {
            ini_set('pcre.jit', $previousJit);
        }
    }

    $previousOrder = mb_detect_order();
    mb_detect_order(['ISO-8859-1', 'UTF-8']);
    try {
        expectFailure(static fn () => $estimator->estimate($password, $context));
        check(Zxcvbn::$calls === $calls, 'ambiguous detection order rejected before vendor invocation');
        check(mb_detect_order() === ['ISO-8859-1', 'UTF-8'], 'detection order unchanged');
    } finally {
        mb_detect_order($previousOrder);
    }

    $active = set_error_handler(static fn (): bool => true);
    restore_error_handler();
    check($active === $callerHandler, 'handler restored after invalid environment');
    check($estimator->estimate($password, $context) === PasswordStrength::VeryStrong, 'supported environment remains usable');
    check(Zxcvbn::$calls === $calls + 1, 'vendor invoked after recovery');

    check($seen === 0, 'upstream warning was not forwarded');
    trigger_error('caller-warning', E_USER_WARNING);
    check($seen === 1, 'caller error handler restored');
} finally {
    restore_error_handler();
}

echo "estimator boundary checks passed\n";
