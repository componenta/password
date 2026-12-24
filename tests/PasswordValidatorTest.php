<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\ArrayPasswordBlocklist;
use Componenta\Stdlib\Exception\PasswordBlocklistException;
use Componenta\Stdlib\Exception\PasswordStrengthEstimationException;
use Componenta\Stdlib\PasswordBlocklistInterface;
use Componenta\Stdlib\PasswordGenerator;
use Componenta\Stdlib\PasswordHasher;
use Componenta\Stdlib\PasswordPolicy;
use Componenta\Stdlib\PasswordStrength;
use Componenta\Stdlib\PasswordStrengthEstimatorInterface;
use Componenta\Stdlib\PasswordValidator;
use Componenta\Stdlib\PasswordViolation;

it('counts Unicode code points, accepts spaces and imposes no character composition rules', function (): void {
    $validator = new PasswordValidator(new ArrayPasswordBlocklist([]));
    foreach ([str_repeat('a', 15), str_repeat('я', 15), str_repeat('🙂', 128),
        str_repeat("e\u{0301}", 8), str_repeat(' ', 15), str_repeat("\n", 15)] as $password) {
        $result = $validator->validate($password);
        expect($result->isValid())->toBeTrue()->and($result->strength)->toBeNull();
    }
    expect($validator->validate(str_repeat("e\u{0301}", 7))->violations)->toBe([PasswordViolation::TooShort]);
});

it('rejects invalid passwords in documented order and does not call dependencies', function (string $password, PasswordViolation $violation): void {
    $blocklist = new class implements PasswordBlocklistInterface {
        public int $calls = 0;
        public function contains(#[\SensitiveParameter] string $password): bool { ++$this->calls; return false; }
    };
    $estimator = new class implements PasswordStrengthEstimatorInterface {
        public int $calls = 0;
        public function estimate(#[\SensitiveParameter] string $password, #[\SensitiveParameter] array $context = []): PasswordStrength {
            ++$this->calls;
            return PasswordStrength::Strong;
        }
    };
    $result = (new PasswordValidator($blocklist, estimator: $estimator))->validate($password);
    expect($result->violations)->toBe([$violation])->and($result->strength)->toBeNull()
        ->and($blocklist->calls)->toBe(0)->and($estimator->calls)->toBe(0);
})->with([
    'empty' => ['', PasswordViolation::TooShort],
    'below minimum' => [str_repeat('a', 14), PasswordViolation::TooShort],
    'over character limit' => [str_repeat('a', 129), PasswordViolation::TooLong],
    'over byte and character limits' => [str_repeat('🙂', 129), PasswordViolation::TooManyBytes],
    'byte limit before NUL' => [str_repeat('x', 513) . "\0", PasswordViolation::TooManyBytes],
    'NUL before encoding' => ["\0\xff", PasswordViolation::ContainsNullByte],
    'invalid leading byte' => ["\xff", PasswordViolation::InvalidEncoding],
    'overlong sequence' => ["\xc0\x80", PasswordViolation::InvalidEncoding],
    'surrogate' => ["\xed\xa0\x80", PasswordViolation::InvalidEncoding],
]);

it('checks the entire password and context before optional estimation', function (): void {
    $estimator = new class implements PasswordStrengthEstimatorInterface {
        public int $calls = 0;
        public function estimate(#[\SensitiveParameter] string $password, #[\SensitiveParameter] array $context = []): PasswordStrength {
            ++$this->calls;
            return PasswordStrength::Strong;
        }
    };
    $known = 'known-password-123';
    $context = 'context-password-123';
    $validator = new PasswordValidator(new ArrayPasswordBlocklist([$known]), estimator: $estimator);
    expect($validator->validate($known)->violations)->toBe([PasswordViolation::Blocklisted])
        ->and($validator->validate($context, [$context])->violations)->toBe([PasswordViolation::Blocklisted])
        ->and($estimator->calls)->toBe(0);
    expect($validator->validate($known . '!')->isValid())->toBeTrue()
        ->and($estimator->calls)->toBe(1);
});

it('passes the exact unmodified password and context to the estimator and applies the inclusive threshold', function (PasswordStrength $score): void {
    $password = " e\u{0301} original пароль ";
    $context = ['username', 'service'];
    $estimator = new class($score, $password, $context) implements PasswordStrengthEstimatorInterface {
        public function __construct(private PasswordStrength $score, private string $expected, private array $expectedContext) {}
        public function estimate(#[\SensitiveParameter] string $password, #[\SensitiveParameter] array $context = []): PasswordStrength {
            if ($password !== $this->expected || $context !== $this->expectedContext) {
                throw new \LogicException('Unexpected estimator input.');
            }
            return $this->score;
        }
    };
    $validator = new PasswordValidator(new ArrayPasswordBlocklist([]), new PasswordPolicy(minimumStrength: PasswordStrength::Strong), $estimator);
    $result = $validator->validate($password, $context);
    $expected = $score->value >= PasswordStrength::Strong->value;
    expect($result->isValid())->toBe($expected)
        ->and($result->strength)->toBe($score)
        ->and($result->violations)->toBe($expected ? [] : [PasswordViolation::InsufficientStrength]);

    $informational = new PasswordValidator(new ArrayPasswordBlocklist([]), estimator: $estimator);
    expect($informational->validate($password, $context)->isValid())->toBeTrue();
})->with(PasswordStrength::cases());

it('rejects an enforced threshold without an estimator', function (): void {
    expect(fn () => new PasswordValidator(new ArrayPasswordBlocklist([]), new PasswordPolicy(minimumStrength: PasswordStrength::VeryWeak)))
        ->toThrow(\InvalidArgumentException::class);
});

it('validates context type, encoding and resource limits even for rejected passwords', function (array $context): void {
    $validator = new PasswordValidator(new ArrayPasswordBlocklist([]));
    expect(fn () => $validator->validate('', $context))->toThrow(\InvalidArgumentException::class);
})->with([
    'non-string value' => [[1]],
    'associative array' => [['name' => 'user']],
    'NUL' => [["a\0b"]],
    'invalid UTF-8' => [["\xff"]],
    'too many entries' => [array_fill(0, 65, 'x')],
    'oversized entry' => [[str_repeat('x', 513)]],
    'oversized total' => [array_fill(0, 9, str_repeat('x', 512))],
]);

it('fails closed and removes secret-bearing provider exceptions', function (): void {
    $secret = 'some-private-password';
    $blocklist = new class implements PasswordBlocklistInterface {
        public function contains(#[\SensitiveParameter] string $password): bool { throw new \RuntimeException($password); }
    };
    $estimator = new class implements PasswordStrengthEstimatorInterface {
        public function estimate(#[\SensitiveParameter] string $password, #[\SensitiveParameter] array $context = []): PasswordStrength {
            throw new \RuntimeException($password . implode('', $context));
        }
    };
    foreach ([
        [new PasswordValidator($blocklist), PasswordBlocklistException::class],
        [new PasswordValidator(new ArrayPasswordBlocklist([]), estimator: $estimator), PasswordStrengthEstimationException::class],
    ] as [$validator, $type]) {
        try {
            $validator->validate($secret, ['private-context']);
            $this->fail('Provider failure was ignored');
        } catch (\RuntimeException $exception) {
            expect($exception)->toBeInstanceOf($type)
                ->and($exception->getPrevious())->toBeNull()
                ->and($exception->getMessage())->not->toContain($secret)
                ->and($exception->getMessage())->not->toContain('private-context');
        }
    }
});

it('enforces bcrypt byte limits and integrates with existing hashing contracts', function (): void {
    $validator = new PasswordValidator(new ArrayPasswordBlocklist([]), new PasswordPolicy(15, 72, 72));
    $hasher = new PasswordHasher(options: ['cost' => 4]);
    foreach ([str_repeat('a', 71), str_repeat('я', 36), (new PasswordGenerator())->generate()] as $password) {
        expect($validator->validate($password)->isValid())->toBeTrue()
            ->and($hasher->verify($password, $hasher->hash($password)))->toBeTrue();
    }
    expect($validator->validate(str_repeat('a', 73))->violations)->toBe([PasswordViolation::TooManyBytes]);
    expect($validator->validate(str_repeat('я', 37))->violations)->toBe([PasswordViolation::TooManyBytes]);
});

it('snapshots referenced context values before invoking dependencies', function (): void {
    $term = 'original-context';
    $context = [&$term];
    $changeContext = static function () use (&$term): void {
        $term = "invalid\0context";
    };

    $blocklist = new class($changeContext) implements PasswordBlocklistInterface {
        public function __construct(private \Closure $changeContext) {}

        public function contains(#[\SensitiveParameter] string $password): bool
        {
            ($this->changeContext)();
            return false;
        }
    };

    $estimator = new class implements PasswordStrengthEstimatorInterface {
        public array $received = [];

        public function estimate(#[\SensitiveParameter] string $password, #[\SensitiveParameter] array $context = []): PasswordStrength
        {
            $this->received = $context;
            $context[0] = 'estimator-mutation';
            return PasswordStrength::Strong;
        }
    };

    $result = (new PasswordValidator($blocklist, estimator: $estimator))->validate('test password of adequate length', $context);
    expect($result->isValid())->toBeTrue()
        ->and($estimator->received)->toBe(['original-context'])
        ->and($term)->toBe("invalid\0context");
});

it('accepts the exact upper length and context limits, without off-by-one errors', function (): void {
    $estimator = new class implements PasswordStrengthEstimatorInterface {
        public function estimate(#[\SensitiveParameter] string $password, #[\SensitiveParameter] array $context = []): PasswordStrength
        {
            return PasswordStrength::Medium;
        }
    };

    $validator = new PasswordValidator(new ArrayPasswordBlocklist([]), estimator: $estimator);
    foreach ([str_repeat('a', 128), str_repeat('🙂', 128)] as $password) {
        expect($validator->validate($password, array_fill(0, 64, str_repeat('x', 64)))->isValid())->toBeTrue()
            ->and($validator->validate($password, [str_repeat('я', 256)])->isValid())->toBeTrue();
    }
    expect(fn () => $validator->validate(str_repeat('a', 128), array_fill(0, 64, str_repeat('x', 65))))
        ->toThrow(\InvalidArgumentException::class);
});

it('uses the configured minimum instead of the default and preserves raw Unicode bytes', function (): void {
    $precomposed = str_repeat('é', 8);
    $decomposed = str_repeat("e\u{0301}", 8);
    $validator = new PasswordValidator(new ArrayPasswordBlocklist([$precomposed]), new PasswordPolicy(minLength: 8));
    expect($validator->validate(str_repeat('a', 7))->violations)->toBe([PasswordViolation::TooShort])
        ->and($validator->validate(str_repeat('a', 8))->isValid())->toBeTrue()
        ->and($validator->validate($precomposed)->violations)->toBe([PasswordViolation::Blocklisted])
        ->and($validator->validate($decomposed)->isValid())->toBeTrue();
});

it('does not invoke the estimator after a blocklist failure', function (): void {
    $blocklist = new class implements PasswordBlocklistInterface {
        public function contains(#[\SensitiveParameter] string $password): bool
        {
            throw new \Componenta\Stdlib\Exception\PasswordBlocklistException('lookup unavailable');
        }
    };
    $estimator = new class implements PasswordStrengthEstimatorInterface {
        public int $calls = 0;

        public function estimate(#[\SensitiveParameter] string $password, #[\SensitiveParameter] array $context = []): PasswordStrength
        {
            ++$this->calls;
            return PasswordStrength::VeryStrong;
        }
    };

    expect(fn () => (new PasswordValidator($blocklist, estimator: $estimator))->validate('adequately long password'))
        ->toThrow(PasswordBlocklistException::class);
    expect($estimator->calls)->toBe(0);
});

it('accepts 128 Unicode code points with Argon2id without truncation', function (): void {
    if (!in_array('argon2id', password_algos(), true)) {
        $this->markTestSkipped('Argon2id is unavailable.');
    }

    $password = str_repeat('🙂', 128);
    $hasher = new PasswordHasher('argon2id', ['memory_cost' => 8192, 'time_cost' => 1]);
    $validator = new PasswordValidator(new ArrayPasswordBlocklist([]));
    expect($validator->validate($password)->isValid())->toBeTrue();
    $hash = $hasher->hash($password);
    expect($hasher->verify($password, $hash))->toBeTrue()
        ->and($hasher->verify($password . 'x', $hash))->toBeFalse()
        ->and($hasher->verify(substr($password, 0, -4), $hash))->toBeFalse();
});
