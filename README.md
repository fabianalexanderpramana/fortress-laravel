# FORTRESS (Laravel)

**F**or **OWASP** **R**isk **T**hreat **R**eduction & **E**mbedded **S**ecurity **S**olutions — security package for **Laravel** applications.

| Module | OWASP focus | Laravel integration |
|--------|-------------|---------------------|
| **Access Guard** | A01 — Broken Access Control | `fortress.permission` middleware, `enforceResource` |
| **Secure Form** | CSRF, injection, parameter tampering | `<secure-form>`, `fortress.secure-form`, verify route |
| **Session Guard** | Session hijacking (cross-machine) | `web` middleware, bind on login |

---

## Requirements

- PHP 8.1+
- Laravel 10, 11, or 12

---

## Installation

Copy the `fortress/` folder into your Laravel project root, then run:

```bash
php fortress/bin/install.php
```

That single command will:

1. Register the path repository and `fortress/laravel` in `composer.json`
2. Run `composer update fortress/laravel`
3. Publish config and assets (`fortress-config`, `fortress-assets`)
4. Add the CSRF exception for `fortress/secure-form/*`
5. Write default FORTRESS variables to `.env` (secrets are generated automatically)

If the package is already required, you can re-run post-install steps only:

```bash
php artisan fortress:install
```

See **[docs/LARAVEL.md](docs/LARAVEL.md)** for CSRF exceptions, Blade usage, Access Guard, and Session Guard.

---

## Package layout

```
fortress/
├── README.md
├── docs/
│   ├── LARAVEL.md
│   └── SECURITY.md
└── laravel/                    # composer package fortress/laravel
    ├── config/
    ├── routes/
    ├── resources/secure-form/frontend/
    └── src/
        ├── FortressServiceProvider.php
        ├── AccessGuard/Core/     # RBAC core
        ├── SessionGuard/Core/    # fingerprint core
        └── SecureForm/           # Backend + Laravel adapters
```

---

## Composer

- **`fortress/laravel`** — sole package (includes all modules)

---

## License

MIT — see [LICENSE](LICENSE).
