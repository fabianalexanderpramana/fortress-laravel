# FORTRESS on Laravel

Package: **`fortress/laravel`** — single Laravel package (Access Guard, Session Guard, Secure Form).

---

## Requirements

- PHP 8.1+
- Laravel 10, 11, or 12

---

## Installation

Copy `fortress/` into your Laravel project root, then:

```bash
php fortress/bin/install.php
```

Manual steps (optional):

### 1. Composer (path repository)

In your Laravel app `composer.json`:

```json
{
  "repositories": [
    { "type": "path", "url": "fortress/laravel", "options": { "symlink": true } }
  ],
  "require": {
    "fortress/laravel": "@dev"
  }
}
```

```bash
composer update fortress/laravel
php artisan fortress:install
```

Register the provider only if package discovery is disabled:

```php
Fortress\Laravel\FortressServiceProvider::class,
```

### 2. Publish configuration and assets

Handled by `fortress:install`. To run manually:

```bash
php artisan vendor:publish --tag=fortress-config
php artisan vendor:publish --tag=fortress-assets
```

Set in `.env` (defaults are written by `fortress:install`):

```env
ACCESS_GUARD_SECRET=your-long-random-secret
SECUREFORM_SECRET=your-long-random-secret
SECUREFORM_COOKIE_SECURE=true
SESSION_GUARD_ENABLED=true
```

### 3. Exclude Laravel CSRF on the Fortress verify route

Handled by `fortress:install`. Manual example:

```php
// bootstrap/app.php (Laravel 11+)
->withMiddleware(function (Middleware $middleware) {
    $middleware->validateCsrfTokens(except: [
        'fortress/secure-form/*',
    ]);
});
```

### 4. Cookie encryption

`FortressServiceProvider` excludes the Fortress CSRF cookie from `EncryptCookies` automatically.

### 5. Blade / verify URL

Use `route('fortress.secure-form.verify')` for `<secure-form csrf-endpoint="...">` — not `verify.php` under `public/`.

After publishing assets, scripts live under `public/vendor/fortress/secure-form/`:

```html
<script src="{{ asset('vendor/fortress/secure-form/secure-form.js') }}"></script>
```

---

## Secure Form

See published `config/secure-form.php`.

### Route middleware

Apply `fortress.secure-form` on POST routes that use `<secure-form>`:

```php
Route::post('/items', [ItemController::class, 'store'])
    ->middleware('fortress.secure-form');
```

### Controller

Do **not** call `SecureForm::require*()` in controllers — use sanitized data from the middleware:

```php
public function store(Request $request)
{
    $data = $request->secureFormData();

    Item::create([
        'name' => trim((string) ($data['name'] ?? '')),
    ]);
}
```

### Blade

```html
<script src="{{ asset('vendor/fortress/secure-form/secure-form.js') }}"></script>

<x-fortress::secure-form-errors />

<secure-form action="{{ route('items.store') }}" method="POST"
    csrf-endpoint="{{ route('fortress.secure-form.verify') }}">
    ...
</secure-form>
```

### Messages

Customize in `config/secure-form.php` under `messages.validation_failed` (or `SECUREFORM_VALIDATION_MESSAGE` in `.env`).

Failed validation redirects back with a flash error (web) or JSON 4xx (API). The package registers a global exception handler as a safety net if `SecureForm::*` is called manually.

---

## Access Guard

`config/access-guard.php` — map roles to permissions. On `User` model, implement `getFortressRoles()` (e.g. return `[(string) $this->role]`).

```php
Route::get('/dropdown-pelayan/{id}', ...)
    ->middleware('fortress.permission:pelayans:dropdown');
```

---

## Session Guard

Enabled via `SESSION_GUARD_ENABLED` in `.env`. Binds fingerprint on login; verifies on authenticated routes.

Add `fortress.session-guard` to routes that require a logged-in user (after `auth`):

```php
Route::middleware(['auth', 'fortress.session-guard'])->group(function () {
    // ...
});
```

After `session()->regenerate()` on login, call `SessionGuardService::bind($request)` so the binding matches the new session (see Breeze `AuthenticatedSessionController` in this repo).

---

## Package layout

```
fortress/laravel/
  config/
  routes/secure-form.php
  resources/secure-form/frontend/
  src/
    AccessGuard/Core/
    SessionGuard/Core/
    SecureForm/Backend/
```

Optional override: `SECUREFORM_BACKEND_PATH` in `.env` (default: package `src/SecureForm/Backend`).

---

## File layout in a Laravel app

```
your-laravel-app/
  fortress/laravel/          # path repo
  config/
    access-guard.php         # published
    secure-form.php
    session-guard.php
  public/vendor/fortress/secure-form/   # published JS
```
