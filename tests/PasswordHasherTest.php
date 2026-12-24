<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\PasswordHasher;

it('hashes and verifies passwords through the native password API', function (): void {
    $hasher = new PasswordHasher(options: ['cost' => 4]);
    $hash = $hasher->hash('secret');

    expect($hasher->verify('secret', $hash))->toBeTrue()
        ->and($hasher->verify('wrong', $hash))->toBeFalse();
});

it('reports when a hash needs to be rehashed with stronger options', function (): void {
    $weak = new PasswordHasher(options: ['cost' => 4]);
    $strong = new PasswordHasher(options: ['cost' => 5]);

    expect($strong->needsRehash($weak->hash('secret')))->toBeTrue();
});

it('exposes hashing configuration and returns changed copies', function (): void {
    $hasher = new PasswordHasher(PASSWORD_BCRYPT, ['cost' => 4]);

    $argon = in_array('argon2id', password_algos(), true) ? $hasher->withAlgorithm('argon2id') : null;
    $strong = $hasher->withOptions(['cost' => 5]);

    expect($hasher->algorithm)->toBe(PASSWORD_BCRYPT)
        ->and($hasher->options)->toBe(['cost' => 4])
        ->and($strong)->not->toBe($hasher)
        ->and($strong->algorithm)->toBe(PASSWORD_BCRYPT)
        ->and($strong->options)->toBe(['cost' => 5]);

    if ($argon !== null) {
        expect($argon->algorithm)->toBe('argon2id')->and($argon->options)->toBe([]);
    }
});


it('rejects passwords that bcrypt would silently truncate', function (): void {
    $hasher = new PasswordHasher(options: ['cost' => 4]);
    $prefix = str_repeat('a', 72);
    $hash = $hasher->hash($prefix);
    expect(fn () => $hasher->hash($prefix . 'b'))->toThrow(\InvalidArgumentException::class)
        ->and($hasher->verify($prefix . 'b', $hash))->toBeFalse()
        ->and($hasher->verify($prefix, $hash))->toBeTrue()
        ->and($hasher->verify($prefix . "\0", $hash))->toBeFalse();
});

it('rejects invalid hashing configuration at construction', function (): void {
    expect(fn () => new PasswordHasher('unknown'))->toThrow(\InvalidArgumentException::class)
        ->and(fn () => new PasswordHasher(options: ['cost' => 3]))->toThrow(\InvalidArgumentException::class)
        ->and(fn () => new PasswordHasher(options: ['memory_cost' => 8192]))->toThrow(\InvalidArgumentException::class);
});

it('does not retain references to mutable caller configuration', function (): void {
    $cost = 4;
    $options = ['cost' => &$cost];
    $hasher = new PasswordHasher(options: $options);
    $cost = 5;
    expect($hasher->options)->toBe(['cost' => 4])
        ->and(password_get_info($hasher->hash('secret')->value)['options']['cost'])->toBe(4);
});

it('validates Argon2 parameters against effective default options', function (): void {
    if (!in_array('argon2id', password_algos(), true)) {
        $this->markTestSkipped('Argon2id is unavailable.');
    }

    expect(fn () => new PasswordHasher('argon2id', ['memory_cost' => 1]))
        ->toThrow(\InvalidArgumentException::class)
        ->and(fn () => new PasswordHasher('argon2id', ['threads' => intdiv(PASSWORD_ARGON2_DEFAULT_MEMORY_COST, 8) + 1]))
        ->toThrow(\InvalidArgumentException::class);
});

it('rejects embedded NUL even below the bcrypt length limit', function (): void {
    $hasher = new PasswordHasher(options: ['cost' => 4]);
    $hash = $hasher->hash('prefix');

    expect(fn () => $hasher->hash("prefix\0suffix"))->toThrow(\InvalidArgumentException::class);
    expect($hasher->verify("prefix\0suffix", $hash))->toBeFalse()
        ->and($hasher->verify('prefix', $hash))->toBeTrue();
});

it('bases verification on the stored hash rather than the configured algorithm', function (): void {
    if (!in_array('argon2id', password_algos(), true)) {
        $this->markTestSkipped('Argon2id is unavailable.');
    }

    $bcrypt = new PasswordHasher(options: ['cost' => 4]);
    $argon = new PasswordHasher('argon2id', ['memory_cost' => 8192, 'time_cost' => 1]);
    $short = 'fixture password';
    $long = str_repeat('x', 73);
    $bcryptHash = $bcrypt->hash($short);
    $argonHash = $argon->hash($long);

    expect($argon->verify($short, $bcryptHash))->toBeTrue()
        ->and($argon->verify("fixture password\0suffix", $bcryptHash))->toBeFalse()
        ->and($bcrypt->verify($long, $argonHash))->toBeTrue()
        ->and($bcrypt->verify(substr($long, 0, 72), $argonHash))->toBeFalse()
        ->and($argon->needsRehash($bcryptHash))->toBeTrue()
        ->and($argon->needsRehash($argonHash))->toBeFalse()
        ->and($bcrypt->needsRehash($bcryptHash))->toBeFalse();
});

it('rejects unsupported crypt hashes even when native password_verify accepts them', function (string $salt): void {
    $password = '12345678';
    $hash = crypt($password, $salt);
    // This precondition ensures the test exercises a real legacy hash rather than an error marker.
    expect(password_verify($password, $hash))->toBeTrue();

    $hasher = new PasswordHasher(options: ['cost' => 4]);
    expect($hasher->verify($password, $hash))->toBeFalse()
        ->and($hasher->verify($password . 'extra', $hash))->toBeFalse()
        ->and($hasher->verify($password . "\0extra", $hash))->toBeFalse();
})->with(['ab', '$1$abc$', '$5$rounds=1000$abc$', '$6$rounds=1000$abc$']);

it('preserves historical bcrypt hash variants while enforcing their input bounds', function (string $variant): void {
    $password = str_repeat('a', 72);
    $hasher = new PasswordHasher(options: ['cost' => 4]);
    $hash = '$' . $variant . substr($hasher->hash($password)->value, 3);

    expect($hasher->verify($password, $hash))->toBeTrue()
        ->and($hasher->verify($password . 'extra', $hash))->toBeFalse()
        ->and($hasher->verify($password . "\0extra", $hash))->toBeFalse();
})->with(['2a', '2b', '2x', '2y']);

it('rejects NUL-bearing or malformed stored hashes', function (string $algorithm): void {
    if (!in_array($algorithm, password_algos(), true)) {
        $this->markTestSkipped('Hash algorithm is unavailable.');
    }

    $options = $algorithm === PASSWORD_BCRYPT
        ? ['cost' => 4]
        : ['memory_cost' => 8192, 'time_cost' => $algorithm === 'argon2i' ? 3 : 1];
    $hasher = new PasswordHasher($algorithm, $options);
    $password = 'fixture password';
    $hash = $hasher->hash($password);

    expect($hasher->verify($password, $hash))->toBeTrue();
    foreach ([$hash . "\0", $hash . "\0garbage", $hash . "\n", '', 'invalid'] as $malformed) {
        expect($hasher->verify($password, $malformed))->toBeFalse();
    }
})->with(['2y', 'argon2i', 'argon2id']);

it('keeps exact binary password verification for supported Argon2 providers', function (string $algorithm): void {
    if (!in_array($algorithm, password_algos(), true)) {
        $this->markTestSkipped('Hash algorithm is unavailable.');
    }

    $hasher = new PasswordHasher($algorithm, ['memory_cost' => 8192, 'time_cost' => $algorithm === 'argon2i' ? 3 : 1]);
    $password = "prefix\0suffix";
    $hash = $hasher->hash($password);

    expect($hasher->verify($password, $hash))->toBeTrue()
        ->and($hasher->verify('prefix', $hash))->toBeFalse()
        ->and($hasher->verify("prefix\0other", $hash))->toBeFalse();
})->with(['argon2i', 'argon2id']);

it('validates Argon2i minimum time cost for the active native provider', function (int $time): void {
    if (!in_array('argon2i', password_algos(), true)) {
        $this->markTestSkipped('Argon2i is unavailable.');
    }

    $options = ['memory_cost' => 8192, 'time_cost' => $time];
    if (PASSWORD_ARGON2_PROVIDER === 'sodium' && $time < 3) {
        expect(fn () => new PasswordHasher('argon2i', $options))->toThrow(\InvalidArgumentException::class);
        return;
    }

    $hasher = new PasswordHasher('argon2i', $options);
    $password = 'fixture password';
    $hash = $hasher->hash($password);
    expect($hasher->verify($password, $hash))->toBeTrue()
        ->and(password_get_info($hash->value)['options']['time_cost'])->toBe($time)
        ->and($hasher->needsRehash($hash))->toBeFalse();
})->with([1, 2, 3]);
