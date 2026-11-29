<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use InvalidArgumentException;
use SensitiveParameter;

final readonly class ArrayPasswordBlocklist implements PasswordBlocklistInterface
{
    /** @var array<string, true> */
    private array $entries;

    /**
     * @param iterable<string> $passwords Known forbidden strings, compared byte for byte.
     * @throws InvalidArgumentException
     */
    public function __construct(#[SensitiveParameter] iterable $passwords)
    {
        $entries = [];
        foreach ($passwords as $password) {
            if (!is_string($password)) {
                throw new InvalidArgumentException('Blocklist entries must be strings.');
            }
            // Prefix prevents PHP's conversion of numeric string keys into integers.
            $entries['p:' . $password] = true;
        }
        $this->entries = $entries;
    }

    #[\Override]
    public function contains(#[SensitiveParameter] string $password): bool
    {
        return isset($this->entries['p:' . $password]);
    }
}
