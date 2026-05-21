<?php

declare(strict_types=1);

namespace CommonPHP\Drivers\Authentication\CommonPHPDatabase;

use CommonPHP\Authentication\AuthenticationResult;
use CommonPHP\Authentication\Contracts\AbstractAuthenticationDriver;
use CommonPHP\Authentication\Contracts\CredentialInterface;
use CommonPHP\Database\Contracts\DatabaseDriverInterface;
use CommonPHP\Database\Contracts\DatabaseInterface;
use CommonPHP\Drivers\Authentication\CommonPHPDatabase\Exceptions\CommonPHPDatabaseAuthDriverException;
use Throwable;

final class CommonPHPDatabaseAuthenticationDriver extends AbstractAuthenticationDriver
{
    private CommonPHPDatabaseAuthOptions $options;

    private PasswordVerifier $passwordVerifier;

    private UserMapper $userMapper;

    /**
     * @param array<string, mixed>|CommonPHPDatabaseAuthOptions|null $options
     */
    public function __construct(
        private readonly DatabaseInterface|DatabaseDriverInterface $database,
        array|CommonPHPDatabaseAuthOptions|null $options = null,
        ?PasswordVerifier $passwordVerifier = null,
        ?UserMapper $userMapper = null,
    ) {
        $this->options = is_array($options)
            ? CommonPHPDatabaseAuthOptions::fromArray($options)
            : ($options ?? new CommonPHPDatabaseAuthOptions());
        $this->passwordVerifier = $passwordVerifier ?? new PasswordVerifier();
        $this->userMapper = $userMapper ?? new UserMapper();
    }

    public function getName(): string
    {
        return 'commonphp-database-auth';
    }

    public function database(): DatabaseInterface|DatabaseDriverInterface
    {
        return $this->database;
    }

    public function options(): CommonPHPDatabaseAuthOptions
    {
        return $this->options;
    }

    public function passwordVerifier(): PasswordVerifier
    {
        return $this->passwordVerifier;
    }

    public function userMapper(): UserMapper
    {
        return $this->userMapper;
    }

    public function supports(CredentialInterface $credentials): bool
    {
        return $credentials->hasSecret();
    }

    public function authenticate(CredentialInterface $credentials): AuthenticationResult
    {
        if (!$credentials->hasSecret()) {
            return $this->invalidCredentials('CommonPHP database authentication requires a secret.');
        }

        $record = $this->findRecord($credentials->identifier());

        if ($record === null) {
            return $this->identityNotFound($credentials->identifier());
        }

        if (!$record->active) {
            return $this->failed('Identity is inactive.', ['identifier' => $record->identifier]);
        }

        if ($record->locked) {
            return AuthenticationResult::locked('Identity is locked.', ['identifier' => $record->identifier]);
        }

        if ($record->credentialsExpired()) {
            return AuthenticationResult::expired('Credentials are expired.', ['identifier' => $record->identifier]);
        }

        if (!$this->passwordVerifier->verify((string) $credentials->secret(), $record->passwordHash)) {
            return $this->invalidCredentials('Invalid CommonPHP database credentials.', [
                'identifier' => $record->identifier,
            ]);
        }

        return $this->authenticated(
            $this->userMapper->identity($record),
            'Authenticated by CommonPHP database.',
            [
                'driver' => $this->getName(),
                'identifier' => $record->identifier,
            ],
        );
    }

    private function findRecord(string $identifier): ?UserRecord
    {
        try {
            $row = $this->database instanceof DatabaseInterface
                ? $this->database->fetchOne(
                    $this->options->selectSql(),
                    $this->options->lookupParameters($identifier),
                    $this->options->connection,
                )
                : $this->database->fetchOne(
                    $this->options->selectSql(),
                    $this->options->lookupParameters($identifier),
                );
        } catch (CommonPHPDatabaseAuthDriverException $exception) {
            throw $exception;
        } catch (Throwable $throwable) {
            throw CommonPHPDatabaseAuthDriverException::forLookup($identifier, $throwable);
        }

        if ($row === false) {
            return null;
        }

        return UserRecord::fromRow($row, $this->options);
    }
}
