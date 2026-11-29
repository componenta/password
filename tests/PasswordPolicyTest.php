<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\PasswordPolicy;
use Componenta\Stdlib\PasswordStrength;
use Componenta\Stdlib\PasswordValidationResult;
use Componenta\Stdlib\PasswordViolation;

it('exposes explicit default limits and accepts valid custom limits', function (): void {
    $policy = new PasswordPolicy();
    expect([$policy->minLength, $policy->maxLength, $policy->maxBytes, $policy->minimumStrength])
        ->toBe([15, 128, 512, null]);
    expect(new PasswordPolicy(1, 1, 1))->toBeInstanceOf(PasswordPolicy::class);
    expect(new PasswordPolicy(8, 72, 72, PasswordStrength::Strong))->toBeInstanceOf(PasswordPolicy::class);
});

it('rejects inconsistent or out-of-range policy limits', function (int $min, int $max, int $bytes): void {
    expect(fn () => new PasswordPolicy($min, $max, $bytes))->toThrow(\InvalidArgumentException::class);
})->with([[0,128,512], [16,15,512], [1,129,512], [1,128,127], [1,128,513], [1,1,0]]);

it('snapshots violation lists including referenced entries', function (): void {
    $violation = PasswordViolation::TooShort;
    $violations = [&$violation];
    $result = new PasswordValidationResult($violations);
    $violation = PasswordViolation::TooLong;
    expect($result->violations)->toBe([PasswordViolation::TooShort])
        ->and($result->strength)->toBeNull()
        ->and($result->isValid())->toBeFalse();
    expect((new PasswordValidationResult([], PasswordStrength::Weak))->isValid())->toBeTrue();
});

it('rejects malformed result values', function (): void {
    foreach ([['too_short'], [2 => PasswordViolation::TooShort],
        [PasswordViolation::TooShort, PasswordViolation::TooShort],
        [PasswordViolation::InsufficientStrength]] as $violations) {
        expect(fn () => new PasswordValidationResult($violations))->toThrow(\InvalidArgumentException::class);
    }
});

it('keeps valid strength violations and preserves the supplied order', function (): void {
    $result = new PasswordValidationResult(
        [PasswordViolation::Blocklisted, PasswordViolation::InsufficientStrength],
        PasswordStrength::Weak,
    );
    expect($result->violations)->toBe([PasswordViolation::Blocklisted, PasswordViolation::InsufficientStrength])
        ->and($result->strength)->toBe(PasswordStrength::Weak)
        ->and($result->isValid())->toBeFalse();
});
