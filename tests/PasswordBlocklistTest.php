<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\ArrayPasswordBlocklist;
use Componenta\Stdlib\CompositePasswordBlocklist;
use Componenta\Stdlib\Exception\PasswordBlocklistException;
use Componenta\Stdlib\PasswordBlocklistInterface;

it('checks exact full strings without normalization or numeric coercion', function (): void {
    $word = 'password';
    $source = [&$word, '0', '01', '0e123', ' Secret ', 'пароль', "a\0b", ''];
    $list = new ArrayPasswordBlocklist($source);
    $word = 'changed';

    foreach (['password','0','01','0e123',' Secret ','пароль',"a\0b",''] as $entry) {
        expect($list->contains($entry))->toBeTrue();
    }
    foreach (['changed','Password','password1','1','0e456','Secret','парол','ab'] as $entry) {
        expect($list->contains($entry))->toBeFalse();
    }

    expect(fn () => new ArrayPasswordBlocklist([123]))->toThrow(\InvalidArgumentException::class);
});

it('combines sources with definitive matches and short circuiting', function (): void {
    $never = new class implements PasswordBlocklistInterface {
        public int $calls = 0;
        public function contains(#[\SensitiveParameter] string $password): bool {
            ++$this->calls;
            return false;
        }
    };
    $list = new CompositePasswordBlocklist([new ArrayPasswordBlocklist(['first']), $never]);
    expect($list->contains('first'))->toBeTrue()->and($never->calls)->toBe(0);
    expect($list->contains('other'))->toBeFalse()->and($never->calls)->toBe(1);
    expect((new CompositePasswordBlocklist([new ArrayPasswordBlocklist([]), new ArrayPasswordBlocklist(['last'])]))
        ->contains('last'))->toBeTrue();
});

it('does not turn an unavailable source into a negative answer or leak the upstream exception', function (): void {
    $failed = new class implements PasswordBlocklistInterface {
        public function contains(#[\SensitiveParameter] string $password): bool {
            throw new \RuntimeException('secret: ' . $password);
        }
    };
    $list = new CompositePasswordBlocklist([$failed, new ArrayPasswordBlocklist(['known'])]);
    expect($list->contains('known'))->toBeTrue();
    try {
        $list->contains('private-password');
        $this->fail('Expected a lookup failure');
    } catch (PasswordBlocklistException $exception) {
        expect($exception->getPrevious())->toBeNull()
            ->and($exception->getMessage())->not->toContain('private-password');
    }
    expect(fn () => new CompositePasswordBlocklist([]))->toThrow(\InvalidArgumentException::class)
        ->and(fn () => new CompositePasswordBlocklist([new \stdClass()]))->toThrow(\InvalidArgumentException::class);
});

it('snapshots a one-shot iterable and the composite source list', function (): void {
    $entries = (static function (): \Generator {
        yield 'duplicate' => 'one';
        yield 'duplicate' => 'two';
    })();
    $list = new ArrayPasswordBlocklist($entries);
    expect($list->contains('one'))->toBeTrue()->and($list->contains('two'))->toBeTrue();

    $source = $list;
    $composite = new CompositePasswordBlocklist([&$source]);
    $source = new ArrayPasswordBlocklist(['three']);
    expect($composite->contains('one'))->toBeTrue()
        ->and($composite->contains('two'))->toBeTrue()
        ->and($composite->contains('three'))->toBeFalse();
});
