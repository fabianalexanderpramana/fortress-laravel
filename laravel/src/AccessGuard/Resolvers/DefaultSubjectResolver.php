<?php

declare(strict_types=1);

namespace Fortress\Laravel\AccessGuard\Resolvers;

use AccessGuard\IdentityToken;
use AccessGuard\Subject;
use Fortress\Laravel\AccessGuard\Contracts\SubjectResolver;
use Illuminate\Http\Request;

final class DefaultSubjectResolver implements SubjectResolver
{
    public function resolve(Request $request): ?Subject
    {
        $secret = (string) config("access-guard.secret", "");
        if ($secret !== "") {
            $auth = (string) $request->header("Authorization", "");
            if (str_starts_with($auth, "Bearer ")) {
                $token = trim(substr($auth, 7));
                if ($token !== "") {
                    $subject = IdentityToken::parse($token, $secret);
                    if ($subject !== null) {
                        return $subject;
                    }
                }
            }
        }

        if ($request->hasSession()) {
            $data = $request->session()->get("fortress_subject");
            if (is_array($data) && isset($data["user_id"]) && (string) $data["user_id"] !== "") {
                return new Subject(
                    (string) $data["user_id"],
                    array_values(array_map("strval", (array) ($data["roles"] ?? []))),
                    array_values(array_map("strval", (array) ($data["permissions"] ?? []))),
                    isset($data["tenant_id"]) ? (string) $data["tenant_id"] : null,
                    is_array($data["attributes"] ?? null) ? $data["attributes"] : []
                );
            }
        }

        $user = $request->user();
        if ($user !== null) {
            return $this->subjectFromUser($user);
        }

        return null;
    }

    private function subjectFromUser(object $user): Subject
    {
        $mapper = config("access-guard.user_subject_mapper");
        if (is_callable($mapper)) {
            $subject = $mapper($user);
            if (!$subject instanceof Subject) {
                throw new \RuntimeException("access-guard.user_subject_mapper must return AccessGuard\\Subject");
            }

            return $subject;
        }

        $roles = ["user"];
        if (method_exists($user, "getFortressRoles")) {
            $roles = $user->getFortressRoles();
        } elseif (property_exists($user, "fortress_roles")) {
            $roles = (array) $user->fortress_roles;
        }

        $permissions = [];
        if (method_exists($user, "getFortressPermissions")) {
            $permissions = $user->getFortressPermissions();
        } elseif (property_exists($user, "fortress_permissions")) {
            $permissions = (array) $user->fortress_permissions;
        }

        $tenantId = null;
        if (property_exists($user, "tenant_id") && $user->tenant_id !== null) {
            $tenantId = (string) $user->tenant_id;
        }

        return new Subject(
            (string) $user->getAuthIdentifier(),
            array_values(array_map("strval", (array) $roles)),
            array_values(array_map("strval", (array) $permissions)),
            $tenantId
        );
    }
}
