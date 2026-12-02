<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\PasswordStrength;
use Componenta\Stdlib\ZxcvbnPasswordStrengthEstimator;

it('uses real zxcvbn scores rather than character composition heuristics', function (): void {
    $estimator = new ZxcvbnPasswordStrengthEstimator();
    expect($estimator->estimate(''))->toBe(PasswordStrength::VeryWeak)
        ->and($estimator->estimate('password'))->toBe(PasswordStrength::VeryWeak);
    expect($estimator->estimate('aaaaaaaaaaaaaaaaaaaa')->value)->toBeLessThan(PasswordStrength::Strong->value);

    // A fixed high-entropy-looking fixture is not an actual user's password.
    $fixture = '9WqvD6kF3pT8mZ2rN5xH';
    expect($estimator->estimate($fixture)->value)->toBeGreaterThan($estimator->estimate('password')->value);
});

it('does not retain the previous user context between calls', function (): void {
    $estimator = new ZxcvbnPasswordStrengthEstimator();
    $password = 'my-unique-account-name-282';
    $without = $estimator->estimate($password);
    $with = $estimator->estimate($password, [$password]);
    expect($with->value)->toBeLessThan($without->value)
        ->and($estimator->estimate($password))->toBe($without);
});

it('supports Unicode and rejects invalid input without truncation', function (): void {
    $estimator = new ZxcvbnPasswordStrengthEstimator();
    expect($estimator->estimate('сложный пароль 🙂'))->toBeInstanceOf(PasswordStrength::class);
    foreach (["\xff", "x\0y", str_repeat('a', 129), str_repeat('🙂', 129)] as $password) {
        expect(fn () => $estimator->estimate($password))->toThrow(\InvalidArgumentException::class);
    }
    expect(fn () => $estimator->estimate('valid', [false]))->toThrow(\InvalidArgumentException::class);
});

it('reports unsupported mbstring encoding without changing it', function (): void {
    $previous = mb_internal_encoding();
    mb_internal_encoding('ISO-8859-1');
    try {
        expect(fn () => (new ZxcvbnPasswordStrengthEstimator())->estimate('fixture password'))
            ->toThrow(\Componenta\Stdlib\Exception\PasswordStrengthEstimationException::class);
        expect(mb_internal_encoding())->toBe('ISO-8859-1');
    } finally {
        mb_internal_encoding($previous);
    }
});

it('maps upstream scores without inventing a rating for Unicode input', function (string $password): void {
    $upstream = (new \ZxcvbnPhp\Zxcvbn())->passwordStrength($password, ['fixture']);
    expect((new ZxcvbnPasswordStrengthEstimator())->estimate($password, ['fixture']))
        ->toBe(PasswordStrength::from($upstream['score']));
})->with(['пароль для теста', '🙂🔑🧪', 'éclair et café', "e\u{0301} example"]);

it('isolates optional dependency and failure paths from the real vendor autoloader', function (?string $disabledHandler): void {
    $arguments = [PHP_BINARY, '-d', 'zend.exception_ignore_args=0'];
    if ($disabledHandler !== null) {
        $arguments = [...$arguments, '-d', 'disable_functions=' . $disabledHandler];
    }
    $process = proc_open(
        [...$arguments, __DIR__ . '/fixtures/estimator-boundary.php'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
    );
    expect($process)->not->toBeFalse();
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $status = proc_close($process);

    expect($status)->toBe(0, $stderr ?: 'Boundary subprocess failed.')
        ->and($stdout)->toBe("estimator boundary checks passed\n")
        ->and($stderr)->toBe('');
})->with([[null], ['set_error_handler'], ['restore_error_handler']]);
