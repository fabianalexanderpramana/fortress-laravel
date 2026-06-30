<?php

declare(strict_types=1);

namespace Fortress\Laravel\SessionGuard\Middleware;

use Closure;
use Fortress\Laravel\SessionGuard\SessionGuardService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use SessionGuard\SessionHijackException;
use Symfony\Component\HttpFoundation\Response;

/**
 * Verifies session fingerprint for authenticated users; logs out on mismatch.
 */
final class VerifySessionBinding
{
    public function __construct(
        private readonly SessionGuardService $sessionGuard
    ) {
    }

    public function handle(Request $request, Closure $next): Response
    {
        if (!config('session-guard.enabled', true) || !Auth::check()) {
            return $next($request);
        }

        try {
            $this->sessionGuard->verify($request);
        } catch (SessionHijackException $e) {
            return $this->invalidateAndRedirect($request, $e);
        }

        return $next($request);
    }

    private function invalidateAndRedirect(Request $request, SessionHijackException $e): Response
    {
        Auth::logout();

        if ($request->hasSession()) {
            $this->sessionGuard->clear($request);
            $request->session()->invalidate();
            $request->session()->regenerateToken();
        }

        if ($request->expectsJson()) {
            return response()->json([
                'message' => (string) config('session-guard.json_message'),
                'reason' => $e->reason(),
            ], 401);
        }

        $routeName = (string) config('session-guard.redirect_route', 'login');
        $redirect = Route::has($routeName)
            ? redirect()->route($routeName)
            : redirect('/' . ltrim($routeName, '/'));

        return $redirect
            ->with('error', (string) config('session-guard.flash_message'))
            ->with('session_guard_reason', $e->reason());
    }
}
