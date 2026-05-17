# CommonPHP Auth CommonPHP Database Driver

Authentication driver for CommonPHP that uses a CommonPHP Database connection as an authentication source.

## Requirements

- PHP `^8.5`
- `comphp/auth:^0.3`
- `comphp/database:^0.3`

## Installation

Once this package is available through your Composer repositories, install it with:

```bash
composer require comphp/auth-comphp-database
```

## Usage

```php
<?php

// TODO: Write usage
```

## Driver Notes

This driver is intended for applications that already use `comphp/database` and want authentication records to be loaded through a CommonPHP database connection.

The driver should keep authentication storage separate from the core auth package while still allowing auth services to work against a common user provider contract.

## Error Handling

Connection, lookup, credential, configuration, and authentication source failures should throw CommonPHP auth or database exceptions instead of returning ambiguous false values.

## Documentation

- [Usage](docs/usage.md)
- [Testing](TESTING.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)

## License

MIT. See [LICENSE.md](LICENSE.md).
