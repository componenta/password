<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use InvalidArgumentException;

final readonly class PasswordPolicy
{
    /**
     * Lengths count Unicode code points; bytes refer to the original UTF-8 string.
     *
     * @throws InvalidArgumentException
     */
    public function __construct(
        public int $minLength = 15,
        public int $maxLength = 128,
        public int $maxBytes = 512,
        public ?PasswordStrength $minimumStrength = null,
    ) {
        if ($minLength < 1 || $maxLength < $minLength || $maxLength > 128
            || $maxBytes < $maxLength || $maxBytes > 512) {
            throw new InvalidArgumentException('Invalid password policy length or byte limits.');
        }
    }
}
