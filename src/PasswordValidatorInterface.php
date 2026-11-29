<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use Componenta\Stdlib\Exception\PasswordBlocklistExceptionInterface;
use Componenta\Stdlib\Exception\PasswordStrengthEstimationExceptionInterface;
use SensitiveParameter;

interface PasswordValidatorInterface
{
    /**
     * Validates a prospective password without changing it or storing it.
     *
     * @param list<string> $context Whole-password guesses and estimator input.
     * @throws \InvalidArgumentException For invalid context.
     * @throws PasswordBlocklistExceptionInterface
     * @throws PasswordStrengthEstimationExceptionInterface
     */
    public function validate(
        #[SensitiveParameter] string $password,
        #[SensitiveParameter] array $context = [],
    ): PasswordValidationResult;
}
