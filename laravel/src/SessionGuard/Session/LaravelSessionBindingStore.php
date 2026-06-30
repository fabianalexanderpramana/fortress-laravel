<?php

declare(strict_types=1);

namespace Fortress\Laravel\SessionGuard\Session;

use Illuminate\Session\Store;
use SessionGuard\Contracts\SessionBindingStore;

final class LaravelSessionBindingStore implements SessionBindingStore
{
    public function __construct(
        private readonly Store $session,
        private readonly string $sessionKey
    ) {
    }

    public function get(): ?array
    {
        $value = $this->session->get($this->sessionKey);

        return is_array($value) ? $this->normalize($value) : null;
    }

    public function put(array $binding): void
    {
        $this->session->put($this->sessionKey, $binding);
    }

    public function forget(): void
    {
        $this->session->forget($this->sessionKey);
    }

    public function has(): bool
    {
        return $this->session->has($this->sessionKey);
    }

    /**
     * @param array<mixed> $value
     * @return array{hash: string, version: int, bound_at: int}|null
     */
    private function normalize(array $value): ?array
    {
        if (!isset($value['hash']) || !is_string($value['hash'])) {
            return null;
        }

        return [
            'hash' => $value['hash'],
            'version' => (int) ($value['version'] ?? 1),
            'bound_at' => (int) ($value['bound_at'] ?? 0),
        ];
    }
}
