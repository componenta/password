<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use Componenta\Stdlib\Exception\PasswordBlocklistExceptionInterface;
use SensitiveParameter;

interface PasswordBlocklistInterface
{
    /**
     * Checks the entire password, not its substrings. False means a completed
     * lookup found no match; it must never represent an unavailable source.
     *
     * @throws PasswordBlocklistExceptionInterface
     */
    public function contains(#[SensitiveParameter] string $password): bool;
}
