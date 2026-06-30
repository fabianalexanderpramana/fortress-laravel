<?php

declare(strict_types=1);

namespace Fortress\Laravel\SessionGuard\Listeners;

use Fortress\Laravel\SessionGuard\SessionGuardService;
use Illuminate\Auth\Events\Login;

final class BindSessionOnLogin
{
    public function __construct(
        private readonly SessionGuardService $sessionGuard
    ) {
    }

    public function handle(Login $event): void
    {
        if (!config('session-guard.enabled', true)) {
            return;
        }

        $this->sessionGuard->bind(request());
    }
}
