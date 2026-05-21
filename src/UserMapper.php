<?php

declare(strict_types=1);

namespace CommonPHP\Drivers\Authentication\CommonPHPDatabase;

use CommonPHP\Authentication\Contracts\IdentityInterface;
use CommonPHP\Authentication\Identity;

final readonly class UserMapper
{
    public function identity(UserRecord $record): IdentityInterface
    {
        return new Identity(
            $record->id,
            $record->name,
            $record->attributes,
            $record->roles,
            $record->permissions,
        );
    }
}
