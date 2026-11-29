<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

it('keeps native password contracts independent of restrictive PCRE settings', function (): void {
    $process = proc_open(
        [PHP_BINARY, '-d', 'pcre.jit=0', '-d', 'pcre.backtrack_limit=0',
            __DIR__ . '/fixtures/runtime-isolation.php'],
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

    expect($status)->toBe(0, $stderr ?: 'Runtime isolation subprocess failed.')
        ->and($stdout)->toBe("runtime isolation checks passed\n")
        ->and($stderr)->toBe('');
});

it('counts Unicode scalar values and rejects malformed UTF-8 without mutating JSON error state', function (): void {
    $validator = new \Componenta\Stdlib\PasswordValidator(
        new \Componenta\Stdlib\ArrayPasswordBlocklist([]),
        new \Componenta\Stdlib\PasswordPolicy(1, 1, 4),
    );

    // Seed JSON's ambient error state; password validation must not overwrite it.
    json_decode('{');
    $error = json_last_error();
    $valid = [];
    $invalid = [];
    try {
        foreach (["\x7f", "\xc2\x80", "\xdf\xbf", "\xe0\xa0\x80", "\xed\x9f\xbf",
            "\xee\x80\x80", "\xef\xbf\xbf", "\xf0\x90\x80\x80", "\xf4\x8f\xbf\xbf"] as $password) {
            $valid[] = $validator->validate($password)->isValid();
        }
        foreach (["\xff", "\x80", "\xc0\x80", "\xe0\x80\x80", "\xed\xa0\x80",
            "\xf0\x80\x80\x80", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xf0\x9f\x99"] as $password) {
            $invalid[] = $validator->validate($password)->violations;
        }
        $after = json_last_error();
    } finally {
        json_decode('null');
    }

    expect($valid)->toBe(array_fill(0, 9, true))
        ->and($invalid)->toBe(array_fill(0, 9, [\Componenta\Stdlib\PasswordViolation::InvalidEncoding]))
        ->and($after)->toBe($error);
});
