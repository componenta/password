<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

enum SerializationMode
{
    case Disabled;
    case Json;
    case Php;
    case All;

    public function allowsJson(): bool
    {
        return $this === self::Json || $this === self::All;
    }

    public function allowsPhp(): bool
    {
        return $this === self::Php || $this === self::All;
    }
}
