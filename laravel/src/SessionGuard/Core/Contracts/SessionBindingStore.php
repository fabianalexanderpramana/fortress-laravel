<?php

declare(strict_types=1);

namespace SessionGuard\Contracts;

interface SessionBindingStore
{
    /**
     * @return array{hash: string, version: int, bound_at: int}|null
     */
    public function get(): ?array;

    /**
     * @param array{hash: string, version: int, bound_at: int} $binding
     */
    public function put(array $binding): void;

    public function forget(): void;

    public function has(): bool;
}
