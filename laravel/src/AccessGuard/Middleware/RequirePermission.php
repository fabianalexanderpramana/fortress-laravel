<?php

declare(strict_types=1);

namespace Fortress\Laravel\AccessGuard\Middleware;

use AccessGuard\AccessDeniedException;
use AccessGuard\AccessGuard;
use Closure;
use Fortress\Laravel\AccessGuard\Contracts\SubjectResolver;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class RequirePermission
{
    public function __construct(
        private readonly AccessGuard $guard,
        private readonly SubjectResolver $subjectResolver
    ) {
    }

    /**
     * @param list<string> $permissions
     */
    public function handle(Request $request, Closure $next, string ...$permissions): Response
    {
        $subject = $this->subjectResolver->resolve($request);
        if ($subject === null) {
            abort(401, "Unauthenticated");
        }

        try {
            foreach ($permissions as $permission) {
                $this->guard->enforce($subject, $permission);
            }
        } catch (AccessDeniedException $e) {
            $code = $e->getCode() >= 400 ? $e->getCode() : 403;
            abort($code, $e->getMessage());
        }

        $request->attributes->set("fortress_subject", $subject);

        return $next($request);
    }
}
