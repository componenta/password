<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\PasswordStrength;
use Componenta\Stdlib\ZxcvbnPasswordStrengthEstimator;

it('uses real zxcvbn scores rather than character composition heuristics', function (): void {
    $estimator = new ZxcvbnPasswordStrengthEstimator();
    expect($estimator->estimate(''))->toBe(PasswordStrength::VeryWeak)
        ->and($estimator->estimate('password'))->toBe(PasswordStrength::VeryWeak)
        ->and($estimator->estimate('correct horse battery staple'))->toBe(PasswordStrength::VeryStrong);
    expect($estimator->estimate('aaaaaaaaaaaaaaaaaaaa')->value)->toBeLessThan(PasswordStrength::Strong->value);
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
