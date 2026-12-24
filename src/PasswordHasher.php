<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use InvalidArgumentException;
use SensitiveParameter;

final readonly class PasswordHasher implements PasswordHasherInterface, PasswordVerifierInterface, PasswordRehashDeciderInterface
{
    public string $algorithm;
    /** @var array<string, positive-int> */
    public array $options;

    /** @param array<array-key, mixed> $options */
    public function __construct(
        string $algorithm = PASSWORD_BCRYPT,
        array $options = [],
    ) {
        if (!in_array($algorithm, password_algos(), true)) {
            throw new InvalidArgumentException('Unsupported password hashing algorithm.');
        }

        $allowed = $algorithm === PASSWORD_BCRYPT
            ? ['cost']
            : ['memory_cost', 'time_cost', 'threads'];

        $snapshot = [];
        foreach ($options as $name => $value) {
            if (!in_array($name, $allowed, true) || !is_int($value) || $value < 1) {
                throw new InvalidArgumentException('Invalid password hashing option.');
            }
            $snapshot[$name] = $value;
        }

        if ($algorithm === PASSWORD_BCRYPT && isset($snapshot['cost'])
            && ($snapshot['cost'] < 4 || $snapshot['cost'] > 31)) {
            throw new InvalidArgumentException('Bcrypt cost must be between 4 and 31.');
        }

        if ($algorithm !== PASSWORD_BCRYPT) {
            self::validateArgonOptions($algorithm, $snapshot, defined('PASSWORD_ARGON2_PROVIDER') ? PASSWORD_ARGON2_PROVIDER : null);
        }

        $this->algorithm = $algorithm;
        $this->options = $snapshot;
    }

    /** @param array<string, positive-int> $options */
    private static function validateArgonOptions(string $algorithm, array $options, ?string $provider): void
    {
        $memory = $options['memory_cost'] ?? PASSWORD_ARGON2_DEFAULT_MEMORY_COST;
        $time = $options['time_cost'] ?? PASSWORD_ARGON2_DEFAULT_TIME_COST;
        $threads = $options['threads'] ?? PASSWORD_ARGON2_DEFAULT_THREADS;

        if ($provider === 'sodium') {
            if (isset($options['threads'])) {
                throw new InvalidArgumentException('The sodium Argon2 provider does not support the threads option.');
            }
            if ($algorithm === 'argon2i' && $time < 3) {
                throw new InvalidArgumentException('The sodium Argon2i provider requires a time cost of at least 3.');
            }
        }

        if ($threads > 0xffffff || $time > 0xffffffff || $memory > 0xffffffff
            || $threads > intdiv($memory, 8)) {
            throw new InvalidArgumentException('Argon2 options exceed supported parameter bounds.');
        }
    }

    #[\Override]
    public function hash(#[SensitiveParameter] string $password): PasswordHash
    {
        if ($this->algorithm === PASSWORD_BCRYPT && (strlen($password) > 72 || str_contains($password, "\0"))) {
            throw new InvalidArgumentException('Bcrypt passwords must not exceed 72 bytes or contain NUL bytes.');
        }

        return new PasswordHash(password_hash($password, $this->algorithm, $this->options));
    }

    #[\Override]
    public function verify(#[SensitiveParameter] string $password, PasswordHash|string $hash): bool
    {
        $hash = (string) $hash;
        // Reject malformed stored hashes before passing them to C-backed providers.
        if (str_contains($hash, "\0")) {
            return false;
        }

        // Verification is governed by the stored hash, not the configured new-hash algorithm.
        if (str_starts_with($hash, '$2a$') || str_starts_with($hash, '$2b$')
            || str_starts_with($hash, '$2x$') || str_starts_with($hash, '$2y$')) {
            // Historical bcrypt variants may not be recognized by password_get_info().
            if (strlen($password) > 72 || str_contains($password, "\0")) {
                return false;
            }
        } elseif (password_get_info($hash)['algo'] === null) {
            // password_verify() also accepts legacy crypt() formats, some of which
            // silently truncate passwords. They are not supported by this package.
            return false;
        }

        return password_verify($password, $hash);
    }

    #[\Override]
    public function needsRehash(string|PasswordHash $hash): bool
    {
        return password_needs_rehash((string) $hash, $this->algorithm, $this->options);
    }

    public function withAlgorithm(string $algorithm): self
    {
        // Options of different algorithms are not interchangeable.
        return new self($algorithm, $algorithm === $this->algorithm ? $this->options : []);
    }

    /** @param array<array-key, mixed> $options */
    public function withOptions(array $options): self
    {
        return new self($this->algorithm, $options);
    }
}
