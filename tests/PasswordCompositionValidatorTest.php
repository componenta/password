<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\PasswordCompositionValidator as Validator;
use Componenta\Stdlib\PasswordCompositionViolation as Violation;

it('collects all composition violations in stable order', function (string $password, array $expected): void {
    expect((new Validator())->validate($password))->toBe($expected);
})->with([
    'empty' => ['', [Violation::TooShort, Violation::MissingUpper, Violation::MissingLower, Violation::MissingDigit, Violation::MissingSpecial]],
    'valid' => ['Abcdef1!', []],
    'short only' => ['Aa1!', [Violation::TooShort]],
    'no upper' => ['abcdef1!', [Violation::MissingUpper]],
    'no lower' => ['ABCDEF1!', [Violation::MissingLower]],
    'no digit' => ['Abcdefg!', [Violation::MissingDigit]],
    'no special' => ['Abcdef12', [Violation::MissingSpecial]],
    'all other classes missing' => ['12345678', [Violation::MissingUpper, Violation::MissingLower, Violation::MissingSpecial]],
    'space is special' => ['Abcdef1 ', []],
    'NUL is special in legacy mode' => ["Abcdef1\0", []],
]);

it('honors independent flags, the inclusive minimum and ignored unknown bits', function (): void {
    expect((new Validator(0, 0))->validate(''))->toBe([])
        ->and((new Validator(3, Validator::REQUIRE_UPPER))->validate('ABC'))->toBe([])
        ->and((new Validator(3, Validator::REQUIRE_UPPER))->validate('abc'))->toBe([Violation::MissingUpper])
        ->and((new Validator(3, Validator::REQUIRE_LOWER | Validator::REQUIRE_DIGIT))->validate('abc'))->toBe([Violation::MissingDigit])
        ->and((new Validator(4, 0))->validate('abc'))->toBe([Violation::TooShort])
        ->and((new Validator(-1, 16))->validate(''))->toBe([])
        ->and((new Validator(129, 0))->validate(str_repeat('a', 129)))->toBe([]);
});

it('retains legacy mbstring length and ASCII character-class semantics', function (): void {
    $original = mb_internal_encoding();
    try {
        mb_internal_encoding('UTF-8');
        expect((new Validator(2, Validator::REQUIRE_SPECIAL))->validate('я'))->toBe([Violation::TooShort])
            ->and((new Validator(2, Validator::REQUIRE_SPECIAL))->validate('я🙂'))->toBe([])
            ->and((new Validator(1, Validator::REQUIRE_UPPER))->validate('Я'))->toBe([Violation::MissingUpper])
            ->and((new Validator(1, Validator::REQUIRE_DIGIT))->validate('١'))->toBe([Violation::MissingDigit]);
        mb_internal_encoding('ISO-8859-1');
        expect((new Validator(2, 0))->validate('я'))->toBe([]);
    } finally {
        mb_internal_encoding($original);
    }
});
