<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use Componenta\Stdlib\Exception\PasswordStrengthEstimationExceptionInterface;
use SensitiveParameter;

interface PasswordStrengthEstimatorInterface
{
    /**
     * Returns a heuristic guessability rating, not a security guarantee.
     *
     * @param list<string> $context User/service-related guesses or terms.
     * @throws \InvalidArgumentException For invalid or unsupported input.
     * @throws PasswordStrengthEstimationExceptionInterface If estimation fails.
     */
    public function estimate(
        #[SensitiveParameter] string $password,
        #[SensitiveParameter] array $context = [],
    ): PasswordStrength;
}
