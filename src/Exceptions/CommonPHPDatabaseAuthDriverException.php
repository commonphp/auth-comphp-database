<?php

declare(strict_types=1);

namespace CommonPHP\Drivers\Authentication\CommonPHPDatabase\Exceptions;

use CommonPHP\Authentication\Exceptions\AuthenticationDriverException;
use Throwable;

class CommonPHPDatabaseAuthDriverException extends AuthenticationDriverException
{
    public static function invalidOption(string $option, string $message): self
    {
        return new self('Invalid CommonPHP database auth option "' . $option . '": ' . $message);
    }

    public static function forLookup(string $identifier, Throwable $previous): self
    {
        return new self(
            'Unable to look up CommonPHP database auth identity "' . $identifier . '".',
            previous: $previous,
        );
    }

    public static function forHydration(string $message, ?Throwable $previous = null): self
    {
        return new self('Unable to hydrate CommonPHP database auth identity: ' . $message, previous: $previous);
    }

    public static function forPasswordVerification(?Throwable $previous = null): self
    {
        return new self('Unable to verify CommonPHP database auth credentials.', previous: $previous);
    }
}
