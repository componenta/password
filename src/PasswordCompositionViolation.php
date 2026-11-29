<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

/** Violations of a legacy character-composition policy, in reporting order. */
enum PasswordCompositionViolation
{
    case TooShort;
    case MissingUpper;
    case MissingLower;
    case MissingDigit;
    case MissingSpecial;
}
