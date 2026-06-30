<?php

declare(strict_types=1);

namespace AccessGuard;

/**
 * RBAC: each role maps to a list of permission strings.
 * Subject may also carry explicit permissions (e.g. from DB at login).
 */
final class PermissionEvaluator
{
    /** @var array<string, list<string>> role => permissions */
    private array $rolePermissions;

    /**
     * @param array<string, array<int, string>> $rolePermissions
     */
    public function __construct(array $rolePermissions = [])
    {
        $normalized = [];
        foreach ($rolePermissions as $role => $perms) {
            $role = (string)$role;
            $normalized[$role] = [];
            foreach ((array)$perms as $p) {
                $p = (string)$p;
                if ($p !== '') {
                    $normalized[$role][] = $p;
                }
            }
        }
        $this->rolePermissions = $normalized;
    }

    /**
     * @return list<string>
     */
    public function effectivePermissions(Subject $subject): array
    {
        $set = [];
        foreach ($subject->permissions as $p) {
            if ($p !== '') {
                $set[$p] = true;
            }
        }
        foreach ($subject->roles as $role) {
            foreach ($this->rolePermissions[$role] ?? [] as $p) {
                $set[$p] = true;
            }
        }
        return \array_keys($set);
    }

    public function hasPermission(Subject $subject, string $permission): bool
    {
        if ($permission === '') {
            return false;
        }
        foreach ($this->effectivePermissions($subject) as $p) {
            if ($p === $permission) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param list<string> $permissions
     */
    public function hasAll(Subject $subject, array $permissions): bool
    {
        foreach ($permissions as $perm) {
            if (!$this->hasPermission($subject, (string)$perm)) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param list<string> $permissions
     */
    public function hasAny(Subject $subject, array $permissions): bool
    {
        foreach ($permissions as $perm) {
            if ($this->hasPermission($subject, (string)$perm)) {
                return true;
            }
        }
        return false;
    }
}
