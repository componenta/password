<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

interface PasswordGeneratorInterface
{
    /**
     * Generates a password of the requested length without retaining it.
     *
     * @throws \InvalidArgumentException For unsupported lengths.
     * @throws \Random\RandomException On failure of the native CSPRNG.
     */
    public function generate(int $length = 24): string;
}
