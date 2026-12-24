<?php

declare(strict_types=1);

use Componenta\Stdlib\ArrayPasswordBlocklist;
use Componenta\Stdlib\PasswordGenerator;
use Componenta\Stdlib\PasswordHasher;
use Componenta\Stdlib\PasswordValidator;
use Componenta\Stdlib\PasswordViolation;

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

// Confirm the subprocess actually exercises a PCRE failure, not the normal path.
check(preg_match('/\A\$2[abxy]\$/', '$2y$') === false, 'PCRE limit exhausted');
check(preg_last_error() === PREG_BACKTRACK_LIMIT_ERROR, 'PCRE failure reason');

$hasher = new PasswordHasher(options: ['cost' => 4]);
$password = str_repeat('a', 72);
$hash = $hasher->hash($password);

// The hash path must also reject overlong input before native bcrypt truncates it.
foreach ([$password . 'x', "a\0x"] as $invalidPassword) {
    try {
        $hasher->hash($invalidPassword);
        throw new RuntimeException('Bcrypt accepted an invalid password.');
    } catch (InvalidArgumentException) {
        // Expected library-level rejection, not a native ValueError or a truncated hash.
    }
}

foreach (['2a', '2b', '2x', '2y'] as $variant) {
    $historical = '$' . $variant . substr($hash->value, 3);
    check($hasher->verify($password, $historical), 'valid bcrypt password');
    check(!$hasher->verify($password . 'x', $historical), 'bcrypt truncation guard');
    check(!$hasher->verify("a\0x", $hasher->hash('a')), 'bcrypt NUL guard');
}

$generator = new PasswordGenerator();
$generated = $generator->generate();
check(strlen($generated) === 24, 'default generator length');
check(strspn($generated, PasswordGenerator::ALPHANUMERIC) === 24, 'generator alphabet');

$validator = new PasswordValidator(new ArrayPasswordBlocklist([]));
check($validator->validate(str_repeat('я', 15), ['valid context'])->isValid(), 'valid Unicode password and context');
check($validator->validate(str_repeat('🙂', 128))->isValid(), 'maximum byte length');
check($validator->validate("\xff")->violations === [PasswordViolation::InvalidEncoding], 'invalid UTF-8');
check($validator->validate(str_repeat('a', 14))->violations === [PasswordViolation::TooShort], 'minimum length');

echo "runtime isolation checks passed\n";
