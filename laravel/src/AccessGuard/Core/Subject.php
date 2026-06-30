<?php

declare(strict_types=1);

namespace AccessGuard;

/**
 * Authenticated principal (from session/JWT/verified token — never from untrusted POST alone).
 */
final class Subject
{
    /**
     * @param list<string> $roles
     * @param list<string> $permissions Explicit permissions (union with role-derived permissions).
     * @param array<string, mixed> $attributes
     */
    public function __construct(
        public readonly string $userId,
        public readonly array $roles = [],
        public readonly array $permissions = [],
        public readonly ?string $tenantId = null,
        public readonly array $attributes = []
    ) {
    }

    public function hasRole(string $role): bool
    {
        return \in_array($role, $this->roles, true);
    }
}
