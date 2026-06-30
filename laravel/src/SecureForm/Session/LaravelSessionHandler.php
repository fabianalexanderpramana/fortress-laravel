<?php

declare(strict_types=1);

namespace Fortress\Laravel\SecureForm\Session;

use Illuminate\Session\Store;

final class LaravelSessionHandler implements \SecureFormSessionHandler
{
    public function __construct(
        private readonly Store $session
    ) {
    }

    public function ensureStarted(): void
    {
        // Started by Laravel "web" middleware.
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return $this->session->get($key, $default);
    }

    public function put(string $key, mixed $value): void
    {
        $this->session->put($key, $value);
    }

    public function pull(string $key, mixed $default = null): mixed
    {
        return $this->session->pull($key, $default);
    }
}
