<?php

declare(strict_types=1);

namespace CommonPHP\Drivers\Authentication\CommonPHPDatabase\Tests\Unit;

use CommonPHP\Authentication\Contracts\AuthenticationDriverInterface;
use CommonPHP\Authentication\Credentials;
use CommonPHP\Authentication\Enums\AuthenticationStatus;
use CommonPHP\Database\Contracts\AbstractDatabaseDriver;
use CommonPHP\Database\DatabaseManager;
use CommonPHP\Database\Enums\FetchMode;
use CommonPHP\Drivers\Authentication\CommonPHPDatabase\CommonPHPDatabaseAuthenticationDriver;
use CommonPHP\Drivers\Authentication\CommonPHPDatabase\CommonPHPDatabaseAuthOptions;
use CommonPHP\Drivers\Authentication\CommonPHPDatabase\Exceptions\CommonPHPDatabaseAuthDriverException;
use CommonPHP\Runtime\Contracts\DriverInterface;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class CommonPHPDatabaseAuthenticationDriverTest extends TestCase
{
    public function testItAuthenticatesDatabaseUsersAndMapsIdentities(): void
    {
        $database = new FakeAuthDatabaseDriver();
        $database->seed([
            'id' => '1',
            'identifier' => 'ada@example.com',
            'password_hash' => password_hash('secret', PASSWORD_DEFAULT),
            'name' => 'Ada Lovelace',
            'attributes' => '{"tenant":"example"}',
            'roles' => '["admin"]',
            'permissions' => 'reports.read,reports.write',
        ]);
        $driver = new CommonPHPDatabaseAuthenticationDriver($database);

        $result = $driver->authenticate(Credentials::password('ada@example.com', 'secret'));

        self::assertInstanceOf(AuthenticationDriverInterface::class, $driver);
        self::assertInstanceOf(DriverInterface::class, $driver);
        self::assertTrue($result->isAuthenticated());
        self::assertSame('1', $result->identity()?->id());
        self::assertSame('Ada Lovelace', $result->identity()?->name());
        self::assertSame('example', $result->identity()?->attribute('tenant'));
        self::assertSame(['admin'], $result->identity()?->roleNames());
        self::assertSame(['reports.read', 'reports.write'], $result->identity()?->directPermissionNames());
        self::assertSame('commonphp-database-auth', $result->detail('driver'));
        self::assertSame('ada@example.com', $result->detail('identifier'));
        self::assertSame(
            'select id, identifier, password_hash, name, attributes, roles, permissions from users where identifier = :identifier',
            $database->log[0]['query'],
        );
    }

    public function testItReturnsExpectedResultsForMissingAndInvalidCredentials(): void
    {
        $database = new FakeAuthDatabaseDriver();
        $database->seed([
            'id' => '1',
            'identifier' => 'ada',
            'password_hash' => password_hash('secret', PASSWORD_DEFAULT),
        ]);
        $driver = new CommonPHPDatabaseAuthenticationDriver(
            $database,
            [
                'nameColumn' => null,
                'attributesColumn' => null,
                'rolesColumn' => null,
                'permissionsColumn' => null,
            ],
        );

        self::assertFalse($driver->supports(new Credentials('ada')));
        self::assertSame(
            AuthenticationStatus::InvalidCredentials,
            $driver->authenticate(new Credentials('ada'))->status(),
        );
        self::assertSame(
            AuthenticationStatus::IdentityNotFound,
            $driver->authenticate(Credentials::password('missing', 'secret'))->status(),
        );
        self::assertSame(
            AuthenticationStatus::InvalidCredentials,
            $driver->authenticate(Credentials::password('ada', 'wrong'))->status(),
        );
    }

    public function testItCanUseDatabaseManagerNamedConnections(): void
    {
        $default = new FakeAuthDatabaseDriver();
        $auth = new FakeAuthDatabaseDriver();
        $auth->seed([
            'id' => '42',
            'identifier' => 'grace',
            'password_hash' => password_hash('secret', PASSWORD_DEFAULT),
        ]);
        $manager = new DatabaseManager();
        $manager->connect('default', $default, default: true);
        $manager->connect('auth', $auth);
        $driver = new CommonPHPDatabaseAuthenticationDriver(
            $manager,
            new CommonPHPDatabaseAuthOptions(
                nameColumn: null,
                attributesColumn: null,
                rolesColumn: null,
                permissionsColumn: null,
                connection: 'auth',
            ),
        );

        $result = $driver->authenticate(Credentials::password('grace', 'secret'));

        self::assertTrue($result->isAuthenticated());
        self::assertSame([], $default->log);
        self::assertNotSame([], $auth->log);
    }

    public function testItSupportsOptionalStatusColumns(): void
    {
        $database = new FakeAuthDatabaseDriver();
        $options = new CommonPHPDatabaseAuthOptions(
            nameColumn: null,
            attributesColumn: null,
            rolesColumn: null,
            permissionsColumn: null,
            activeColumn: 'active',
            lockedColumn: 'locked',
            credentialsExpiresAtColumn: 'password_expires_at',
        );
        $driver = new CommonPHPDatabaseAuthenticationDriver($database, $options);

        $database->seed([
            'id' => 'inactive',
            'identifier' => 'inactive',
            'password_hash' => password_hash('secret', PASSWORD_DEFAULT),
            'active' => 0,
            'locked' => 0,
            'password_expires_at' => null,
        ]);
        $database->seed([
            'id' => 'locked',
            'identifier' => 'locked',
            'password_hash' => password_hash('secret', PASSWORD_DEFAULT),
            'active' => 1,
            'locked' => 1,
            'password_expires_at' => null,
        ]);
        $database->seed([
            'id' => 'expired',
            'identifier' => 'expired',
            'password_hash' => password_hash('secret', PASSWORD_DEFAULT),
            'active' => 1,
            'locked' => 0,
            'password_expires_at' => '2000-01-01 00:00:00',
        ]);

        self::assertSame(
            AuthenticationStatus::Failed,
            $driver->authenticate(Credentials::password('inactive', 'secret'))->status(),
        );
        self::assertSame(
            AuthenticationStatus::Locked,
            $driver->authenticate(Credentials::password('locked', 'secret'))->status(),
        );
        self::assertSame(
            AuthenticationStatus::Expired,
            $driver->authenticate(Credentials::password('expired', 'secret'))->status(),
        );
    }

    public function testItRejectsInvalidOptionsAndCorruptRows(): void
    {
        $this->expectException(CommonPHPDatabaseAuthDriverException::class);

        new CommonPHPDatabaseAuthOptions(table: 'users; drop table users');
    }

    public function testCorruptJsonAttributesThrowDriverExceptions(): void
    {
        $database = new FakeAuthDatabaseDriver();
        $database->seed([
            'id' => '1',
            'identifier' => 'ada',
            'password_hash' => password_hash('secret', PASSWORD_DEFAULT),
            'name' => 'Ada',
            'attributes' => '{',
            'roles' => '[]',
            'permissions' => '[]',
        ]);
        $driver = new CommonPHPDatabaseAuthenticationDriver($database);

        $this->expectException(CommonPHPDatabaseAuthDriverException::class);

        $driver->authenticate(Credentials::password('ada', 'secret'));
    }
}

final class FakeAuthDatabaseDriver extends AbstractDatabaseDriver
{
    /**
     * @var array<string, array<string, mixed>>
     */
    private array $rows = [];

    /**
     * @var list<array{action: string, query: string, parameters: array<string|int, mixed>}>
     */
    public array $log = [];

    public function getName(): string
    {
        return 'fake-auth-database';
    }

    /**
     * @param array<string, mixed> $row
     */
    public function seed(array $row): void
    {
        $identifier = $row['identifier'] ?? null;

        if (!is_string($identifier)) {
            throw new RuntimeException('Fake auth rows require an identifier string.');
        }

        $this->rows[$identifier] = $row;
    }

    public function execute(string $query, array $parameters = []): int|bool
    {
        $this->log[] = ['action' => 'execute', 'query' => $query, 'parameters' => $parameters];

        return 1;
    }

    public function fetchOne(string $query, array $parameters = []): array|false
    {
        $this->log[] = ['action' => 'fetch one', 'query' => $query, 'parameters' => $parameters];

        $normalized = $this->normalize($query);

        if (!str_starts_with($normalized, 'select ') || !str_contains($normalized, ' from users where identifier = :identifier')) {
            throw new RuntimeException('Unsupported fake auth query: ' . $query);
        }

        return $this->rows[(string) $parameters['identifier']] ?? false;
    }

    public function fetchAll(
        string $query,
        array $parameters = [],
        FetchMode $fetchMode = FetchMode::FETCH_ASSOC,
    ): array {
        return [];
    }

    public function beginTransaction(): void
    {
    }

    public function commit(): void
    {
    }

    public function rollBack(): void
    {
    }

    public function lastInsertId(): string|false
    {
        return false;
    }

    public function ping(): bool
    {
        return true;
    }

    private function normalize(string $query): string
    {
        return strtolower(trim(preg_replace('/\s+/', ' ', $query) ?? $query));
    }
}
