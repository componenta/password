<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

final readonly class PasswordHash implements \Stringable, \JsonSerializable
{
    public private(set) string $value;
    public string $algorithm;
    /** @var array<string, int> */
    public array $options;

    public function __construct(
        #[\SensitiveParameter] string $value,
        private(set) SerializationMode $mode = SerializationMode::Disabled,
    ) {
        if ($value === '' || str_contains($value, "\0")) {
            throw new \InvalidArgumentException('Invalid password hash.');
        }
        // Native password APIs must still work when the application's PCRE limits are exhausted.
        $cost = self::bcryptCost($value);
        if ($cost !== null) {
            $this->algorithm = PASSWORD_BCRYPT;
            $this->options = ['cost' => $cost];
        } else {
            $info = password_get_info($value);
            if (!in_array($info['algo'], ['argon2i', 'argon2id'], true)) {
                throw new \InvalidArgumentException('Unsupported or malformed password hash.');
            }
            $this->algorithm = $info['algo'];
            $this->options = self::argonOptions($value, $info['options']);
        }
        $this->value = $value;
    }

    private static function bcryptCost(#[\SensitiveParameter] string $value): ?int
    {
        if (strlen($value) !== 60 || !in_array(substr($value, 0, 4), ['$2a$', '$2b$', '$2x$', '$2y$'], true)
            || strspn($value, '0123456789', 4, 2) !== 2 || $value[6] !== '$'
            || strspn($value, './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', 7) !== 53) {
            return null;
        }

        $cost = (int) substr($value, 4, 2);
        return $cost >= 4 && $cost <= 31 ? $cost : null;
    }

    /**
     * @param array<string, mixed> $options
     * @return array<string, int>
     */
    private static function argonOptions(#[\SensitiveParameter] string $value, array $options): array
    {
        $memory = $options['memory_cost'] ?? null;
        $time = $options['time_cost'] ?? null;
        $threads = $options['threads'] ?? null;
        $parts = explode('$', $value, 7);
        if (!is_int($memory) || $memory < 1 || !is_int($time) || $time < 1 || !is_int($threads) || $threads < 1
            || count($parts) !== 6 || $parts[0] !== '' || !in_array($parts[1], ['argon2i', 'argon2id'], true)
            || !in_array($parts[2], ['v=16', 'v=19'], true)
            || $parts[3] !== "m=$memory,t=$time,p=$threads") {
            throw new \InvalidArgumentException('Unsupported or malformed password hash.');
        }
        foreach ([$parts[4], $parts[5]] as $field) {
            if ($field === '' || strspn($field, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/') !== strlen($field)) {
                throw new \InvalidArgumentException('Unsupported or malformed password hash.');
            }
        }

        return ['memory_cost' => $memory, 'time_cost' => $time, 'threads' => $threads];
    }

    public function __toString(): string
    {
        return $this->value;
    }

    public function equals(self $other): bool
    {
        return hash_equals($this->value, $other->value);
    }

    public function withMode(SerializationMode $mode): self
    {
        return $mode === $this->mode ? $this : new self($this->value, $mode);
    }

    public function jsonSerialize(): string
    {
        if (!$this->mode->allowsJson()) {
            throw new \LogicException('JSON serialization of password hashes is disabled.');
        }

        return $this->value;
    }

    /** @return array{value: string} */
    public function __serialize(): array
    {
        if (!$this->mode->allowsPhp()) {
            throw new \LogicException('PHP serialization of password hashes is disabled.');
        }

        return ['value' => $this->value];
    }

    /** @param array<mixed> $data */
    public function __unserialize(#[\SensitiveParameter] array $data): void
    {
        if (isset($this->value)) {
            throw new \LogicException('Password hash is already initialized.');
        }
        if (count($data) !== 1 || !isset($data['value']) || !is_string($data['value'])) {
            throw new \UnexpectedValueException('Invalid serialized password hash.');
        }

        // Serialization permission is local policy, never restored from data.
        $this->__construct($data['value'], SerializationMode::Disabled);
    }

    public function __debugInfo(): array
    {
        return ['algorithm' => $this->algorithm, 'value' => '[REDACTED]'];
    }
}
