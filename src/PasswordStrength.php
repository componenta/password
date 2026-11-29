<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

enum PasswordStrength: int
{
    case VeryWeak = 0;
    case Weak = 1;
    case Medium = 2;
    case Strong = 3;
    case VeryStrong = 4;
}
