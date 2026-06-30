<?php

declare(strict_types=1);

namespace AccessGuard;

/**
 * Facade: permission checks + optional resource ownership (IDOR-style defense).
 */
final class AccessGuard
{
    public function __construct(
        private readonly PermissionEvaluator $evaluator
    ) {
    }

    public function can(Subject $subject, string $permission): bool
    {
        return $this->evaluator->hasPermission($subject, $permission);
    }

    public function enforce(Subject $subject, string $permission): void
    {
        if (!$this->evaluator->hasPermission($subject, $permission)) {
            throw new AccessDeniedException(
                'Missing permission: ' . $permission,
                AccessDeniedException::REASON_MISSING_PERMISSION
            );
        }
    }

    /**
     * @param list<string> $permissions
     */
    public function enforceAll(Subject $subject, array $permissions): void
    {
        foreach ($permissions as $p) {
            $this->enforce($subject, (string)$p);
        }
    }

    /**
     * @param list<string> $permissions
     */
    public function enforceAny(Subject $subject, array $permissions): void
    {
        if ($permissions === []) {
            throw new AccessDeniedException(
                'enforceAny requires at least one permission',
                AccessDeniedException::REASON_MISSING_PERMISSION
            );
        }
        if (!$this->evaluator->hasAny($subject, $permissions)) {
            throw new AccessDeniedException(
                'Missing any of permissions: ' . \implode(', ', $permissions),
                AccessDeniedException::REASON_MISSING_PERMISSION
            );
        }
    }

    /**
     * @template T of object|array
     * @param T|null $resource
     * @param list<string>|null $adminRoles If subject has any of these roles, ownership check is skipped.
     * @return T
     */
    public function enforceResource(
        Subject $subject,
        string $permission,
        mixed $resource,
        string $ownerField = 'user_id',
        ?array $adminRoles = null,
        bool $hideNotFound = false
    ): mixed {
        $this->enforce($subject, $permission);
        if ($resource === null) {
            $this->denyNotFound($hideNotFound);
        }
        if ($adminRoles !== null) {
            foreach ($adminRoles as $r) {
                if ($subject->hasRole((string)$r)) {
                    return $resource;
                }
            }
        }
        $ownerId = self::readOwnerId($resource, $ownerField);
        if ($ownerId === null || $ownerId !== $subject->userId) {
            if ($hideNotFound) {
                $this->denyNotFound(true);
            }
            throw new AccessDeniedException(
                'Subject is not allowed to access this resource',
                AccessDeniedException::REASON_NOT_RESOURCE_OWNER
            );
        }
        return $resource;
    }

    /**
     * Optional tenant isolation: resource must have tenant field matching subject (unless admin).
     *
     * @param list<string>|null $adminRoles
     */
    public function enforceTenant(
        Subject $subject,
        string $permission,
        mixed $resource,
        string $tenantField = 'tenant_id',
        ?array $adminRoles = null,
        bool $hideNotFound = false
    ): mixed {
        $this->enforce($subject, $permission);
        if ($resource === null) {
            $this->denyNotFound($hideNotFound);
        }
        if ($subject->tenantId === null || $subject->tenantId === '') {
            throw new AccessDeniedException(
                'Subject has no tenant context',
                AccessDeniedException::REASON_MISSING_PERMISSION
            );
        }
        if ($adminRoles !== null) {
            foreach ($adminRoles as $r) {
                if ($subject->hasRole((string)$r)) {
                    return $resource;
                }
            }
        }
        $tid = self::readOwnerId($resource, $tenantField);
        if ($tid === null || $tid !== $subject->tenantId) {
            if ($hideNotFound) {
                $this->denyNotFound(true);
            }
            throw new AccessDeniedException(
                'Subject tenant does not match resource',
                AccessDeniedException::REASON_NOT_RESOURCE_OWNER
            );
        }
        return $resource;
    }

    private function denyNotFound(bool $hideNotFound): void
    {
        if ($hideNotFound) {
            throw new AccessDeniedException(
                'Not found',
                AccessDeniedException::REASON_NOT_RESOURCE_OWNER,
                404
            );
        }
        throw new AccessDeniedException(
            'Resource not found',
            AccessDeniedException::REASON_NOT_RESOURCE_OWNER
        );
    }

    /**
     * @param object|array<string, mixed> $resource
     */
    private static function readOwnerId(mixed $resource, string $field): ?string
    {
        if (\is_array($resource)) {
            if (!\array_key_exists($field, $resource)) {
                return null;
            }
            $v = $resource[$field];
            return $v === null ? null : (string)$v;
        }
        if (\is_object($resource)) {
            if ($resource instanceof \ArrayAccess && isset($resource[$field])) {
                $v = $resource[$field];
                return $v === null ? null : (string)$v;
            }
            if (\method_exists($resource, 'getAttribute')) {
                $v = $resource->getAttribute($field);
                if ($v !== null) {
                    return (string)$v;
                }
            }
            if (\property_exists($resource, $field)) {
                $v = $resource->{$field};
                return $v === null ? null : (string)$v;
            }
        }
        return null;
    }
}
