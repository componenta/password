<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use LogicException;
use SensitiveParameter;

/**
 * Compatibility validator for existing character-composition policies.
 *
 * Prefer PasswordValidator and a maintained blocklist for new credentials.
 */
final readonly class PasswordCompositionValidator
{
    public const int REQUIRE_UPPER = 1 << 0;
    public const int REQUIRE_LOWER = 1 << 1;
    public const int REQUIRE_DIGIT = 1 << 2;
    public const int REQUIRE_SPECIAL = 1 << 3;

    /**
     * Length follows mb_strlen's current internal encoding for compatibility.
     * Unknown flag bits are ignored; no new minimum/maximum limits are imposed.
     *
     * @throws LogicException If the optional mbstring extension is unavailable.
     */
    public function __construct(
        private int $min = 8,
        private int $flags = self::REQUIRE_UPPER | self::REQUIRE_LOWER | self::REQUIRE_DIGIT | self::REQUIRE_SPECIAL,
    ) {
        if (!extension_loaded('mbstring')) {
            throw new LogicException('PasswordCompositionValidator requires ext-mbstring.');
        }
    }

    /** @return list<PasswordCompositionViolation> All violations, without the original password. */
    public function validate(#[SensitiveParameter] string $password): array
    {
        $violations = [];

        if (mb_strlen($password) < $this->min) {
            $violations[] = PasswordCompositionViolation::TooShort;
        }
        if (($this->flags & self::REQUIRE_UPPER) && !preg_match('/[A-Z]/', $password)) {
            $violations[] = PasswordCompositionViolation::MissingUpper;
        }
        if (($this->flags & self::REQUIRE_LOWER) && !preg_match('/[a-z]/', $password)) {
            $violations[] = PasswordCompositionViolation::MissingLower;
        }
        if (($this->flags & self::REQUIRE_DIGIT) && !preg_match('/\d/', $password)) {
            $violations[] = PasswordCompositionViolation::MissingDigit;
        }
        if (($this->flags & self::REQUIRE_SPECIAL) && !preg_match('/[^A-Za-z0-9]/', $password)) {
            $violations[] = PasswordCompositionViolation::MissingSpecial;
        }

        return $violations;
    }
}
