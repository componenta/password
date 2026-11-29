<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

enum PasswordViolation: string
{
    case TooShort = 'too_short';
    case TooLong = 'too_long';
    case TooManyBytes = 'too_many_bytes';
    case InvalidEncoding = 'invalid_encoding';
    case ContainsNullByte = 'contains_null_byte';
    case Blocklisted = 'blocklisted';
    case InsufficientStrength = 'insufficient_strength';
}
