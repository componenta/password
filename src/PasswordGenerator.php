<?php

declare(strict_types=1);

namespace Componenta\Stdlib;

use InvalidArgumentException;
use Random\Engine\Secure;
use Random\Randomizer;

final readonly class PasswordGenerator implements PasswordGeneratorInterface
{
    public const ALPHANUMERIC = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    public const SYMBOLS = '!#$%&()*+,-./:;=?@[]^_{|}~';

    private Randomizer $randomizer;
    /** @var non-empty-string */
    private string $alphabet;

    /**
     * @param string $alphabet Unique printable ASCII characters (including space).
     * @throws InvalidArgumentException
     */
    public function __construct(string $alphabet = self::ALPHANUMERIC)
    {
        if (strlen($alphabet) < 2 || strlen($alphabet) > 95) {
            throw new InvalidArgumentException('Password alphabet must contain 2 to 95 unique printable ASCII characters.');
        }

        $seen = [];
        for ($i = 0, $length = strlen($alphabet); $i < $length; ++$i) {
            $byte = ord($alphabet[$i]);
            if ($byte < 32 || $byte > 126 || isset($seen[$byte])) {
                throw new InvalidArgumentException('Password alphabet must contain 2 to 95 unique printable ASCII characters.');
            }
            $seen[$byte] = true;
        }

        $this->alphabet = $alphabet;
        $this->randomizer = new Randomizer(new Secure());
    }

    #[\Override]
    public function generate(int $length = 24): string
    {
        if ($length < 1 || $length > 1024) {
            throw new InvalidArgumentException('Password length must be between 1 and 1024.');
        }

        return $this->randomizer->getBytesFromString($this->alphabet, $length);
    }
}
