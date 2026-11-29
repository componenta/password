<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use Componenta\Stdlib\Exception\PasswordBlocklistException;
use Componenta\Stdlib\Exception\PasswordStrengthEstimationException;
use Componenta\Stdlib\Internal\PasswordInput;
use InvalidArgumentException;
use SensitiveParameter;
use Throwable;

final readonly class PasswordValidator implements PasswordValidatorInterface
{
    /** @throws InvalidArgumentException */
    public function __construct(
        private PasswordBlocklistInterface $blocklist,
        private PasswordPolicy $policy = new PasswordPolicy(),
        private ?PasswordStrengthEstimatorInterface $estimator = null,
    ) {
        if ($policy->minimumStrength !== null && $estimator === null) {
            throw new InvalidArgumentException('A minimum password strength requires an estimator.');
        }
    }

    /**
     * @throws InvalidArgumentException
     * @throws PasswordBlocklistException
     * @throws PasswordStrengthEstimationException
     */
    #[\Override]
    public function validate(
        #[SensitiveParameter] string $password,
        #[SensitiveParameter] array $context = [],
    ): PasswordValidationResult {
        $context = PasswordInput::snapshotContext($context);

        if (strlen($password) > $this->policy->maxBytes) {
            return new PasswordValidationResult([PasswordViolation::TooManyBytes]);
        }
        if (str_contains($password, "\0")) {
            return new PasswordValidationResult([PasswordViolation::ContainsNullByte]);
        }

        $length = PasswordInput::length($password);
        if ($length === false) {
            return new PasswordValidationResult([PasswordViolation::InvalidEncoding]);
        }
        if ($length < $this->policy->minLength) {
            return new PasswordValidationResult([PasswordViolation::TooShort]);
        }
        if ($length > $this->policy->maxLength) {
            return new PasswordValidationResult([PasswordViolation::TooLong]);
        }
        if (in_array($password, $context, true)) {
            return new PasswordValidationResult([PasswordViolation::Blocklisted]);
        }

        try {
            $blocked = $this->blocklist->contains($password);
        } catch (Throwable) {
            throw new PasswordBlocklistException('Password blocklist lookup failed.');
        }
        if ($blocked) {
            return new PasswordValidationResult([PasswordViolation::Blocklisted]);
        }

        if ($this->estimator === null) {
            return new PasswordValidationResult([]);
        }

        try {
            $strength = $this->estimator->estimate($password, $context);
        } catch (Throwable) {
            throw new PasswordStrengthEstimationException('Password strength estimation failed.');
        }

        if ($this->policy->minimumStrength !== null
            && $strength->value < $this->policy->minimumStrength->value) {
            return new PasswordValidationResult([PasswordViolation::InsufficientStrength], $strength);
        }

        return new PasswordValidationResult([], $strength);
    }
}
