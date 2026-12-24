<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use InvalidArgumentException;

final readonly class PasswordValidationResult
{
    /** @var list<PasswordViolation> */
    public array $violations;

    /**
     * @param list<PasswordViolation> $violations
     * @throws InvalidArgumentException
     */
    public function __construct(
        array $violations,
        public ?PasswordStrength $strength = null,
    ) {
        $this->violations = self::snapshot($violations);
        if (in_array(PasswordViolation::InsufficientStrength, $this->violations, true) && $strength === null) {
            throw new InvalidArgumentException('A strength violation requires a strength estimate.');
        }
    }

    /**
     * @param array<mixed> $violations
     * @return list<PasswordViolation>
     */
    private static function snapshot(array $violations): array
    {
        if (!array_is_list($violations)) {
            throw new InvalidArgumentException('Password violations must be a list.');
        }

        $snapshot = [];
        foreach ($violations as $violation) {
            if (!$violation instanceof PasswordViolation || in_array($violation, $snapshot, true)) {
                throw new InvalidArgumentException('Invalid or duplicate password violation.');
            }
            $snapshot[] = $violation;
        }

        return $snapshot;
    }

    public function isValid(): bool
    {
        return $this->violations === [];
    }
}
