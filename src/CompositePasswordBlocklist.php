<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use Componenta\Stdlib\Exception\PasswordBlocklistException;
use InvalidArgumentException;
use SensitiveParameter;
use Throwable;

final readonly class CompositePasswordBlocklist implements PasswordBlocklistInterface
{
    /** @var non-empty-list<PasswordBlocklistInterface> */
    private array $blocklists;

    /**
     * @param iterable<PasswordBlocklistInterface> $blocklists At least one source.
     * @throws InvalidArgumentException
     */
    public function __construct(iterable $blocklists)
    {
        $this->blocklists = self::snapshot($blocklists);
    }

    /**
     * @param iterable<mixed> $blocklists
     * @return non-empty-list<PasswordBlocklistInterface>
     */
    private static function snapshot(iterable $blocklists): array
    {
        $snapshot = [];
        foreach ($blocklists as $blocklist) {
            if (!$blocklist instanceof PasswordBlocklistInterface) {
                throw new InvalidArgumentException('Invalid password blocklist.');
            }
            $snapshot[] = $blocklist;
        }

        if ($snapshot === []) {
            throw new InvalidArgumentException('At least one password blocklist is required.');
        }
        return $snapshot;
    }

    /**
     * @throws PasswordBlocklistException If no match was found and any source failed.
     */
    #[\Override]
    public function contains(#[SensitiveParameter] string $password): bool
    {
        $failed = false;
        foreach ($this->blocklists as $blocklist) {
            try {
                if ($blocklist->contains($password)) {
                    return true;
                }
            } catch (Throwable) {
                // A later definitive match is sufficient; an unknown result is not.
                $failed = true;
            }
        }

        if ($failed) {
            // Do not retain an upstream exception that may contain the secret.
            throw new PasswordBlocklistException('A password blocklist lookup failed.');
        }

        return false;
    }
}
