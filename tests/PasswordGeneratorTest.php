<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\PasswordGenerator;
use Componenta\Stdlib\PasswordGeneratorInterface;

it('generates the requested number of characters from the configured alphabet', function (): void {
    $generator = new PasswordGenerator();
    expect($generator)->toBeInstanceOf(PasswordGeneratorInterface::class);
    expect(strlen($generator->generate()))->toBe(24);

    foreach ([1, 24, 72, 128, 1024] as $length) {
        $password = $generator->generate($length);
        expect(strlen($password))->toBe($length)
            ->and(strspn($password, PasswordGenerator::ALPHANUMERIC))->toBe($length);
    }

    $alphabet = '0 !';
    $password = (new PasswordGenerator($alphabet))->generate(128);
    expect(strlen($password))->toBe(128)
        ->and(strspn($password, $alphabet))->toBe(128);
});

it('accepts all 95 printable ASCII characters and a disjoint symbol set', function (): void {
    $alphabet = implode('', array_map(chr(...), range(32, 126)));
    $password = (new PasswordGenerator($alphabet))->generate(128);
    expect(strspn($password, $alphabet))->toBe(128);

    $alphabet = PasswordGenerator::ALPHANUMERIC . PasswordGenerator::SYMBOLS;
    expect(strspn((new PasswordGenerator($alphabet))->generate(128), $alphabet))->toBe(128);
});

it('rejects invalid or biased alphabets', function (string $alphabet): void {
    expect(fn () => new PasswordGenerator($alphabet))->toThrow(\InvalidArgumentException::class);
})->with([
    'empty' => '',
    'single character' => 'a',
    'duplicate' => 'aa',
    'non-adjacent duplicate' => 'aba',
    'LF' => "a\n",
    'NUL' => "a\0",
    'non-ASCII' => 'аб',
    'invalid UTF-8' => "a\xff",
    'over 95 bytes' => str_repeat('a', 96),
]);

it('rejects unsupported lengths before generating', function (int $length): void {
    expect(fn () => (new PasswordGenerator())->generate($length))->toThrow(\InvalidArgumentException::class);
})->with([PHP_INT_MIN, -1, 0, 1025, PHP_INT_MAX]);

it('uses the two-character lower alphabet bound without testing randomness statistically', function (): void {
    $generator = new PasswordGenerator('01');
    foreach ([1, 2, 1024, 1] as $length) {
        $password = $generator->generate($length);
        expect(strlen($password))->toBe($length)
            ->and(strspn($password, '01'))->toBe($length);
    }
});
