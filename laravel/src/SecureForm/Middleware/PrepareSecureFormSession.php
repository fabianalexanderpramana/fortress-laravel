<?php

declare(strict_types=1);

namespace Fortress\Laravel\SecureForm\Middleware;

use Closure;
use Fortress\Laravel\SecureForm\SecureFormBootstrap;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Binds Fortress Secure Form session state to Laravel's session on every web request.
 */
final class PrepareSecureFormSession
{
    public function handle(Request $request, Closure $next): Response
    {
        SecureFormBootstrap::prepareRequest($request);

        return $next($request);
    }
}
