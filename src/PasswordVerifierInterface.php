<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

interface PasswordVerifierInterface
{
    /**
     * Verifies a password against a hash.
     */
    public function verify(#[\SensitiveParameter] string $password, string|PasswordHash $hash): bool;
}
