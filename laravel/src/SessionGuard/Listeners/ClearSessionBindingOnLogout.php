<?php

declare(strict_types=1);

namespace Fortress\Laravel\SessionGuard\Listeners;

use Fortress\Laravel\SessionGuard\SessionGuardService;
use Illuminate\Auth\Events\Logout;
use Illuminate\Http\Request;

final class ClearSessionBindingOnLogout
{
    public function __construct(
        private readonly SessionGuardService $sessionGuard,
        private readonly Request $request
    ) {
    }

    public function handle(Logout $event): void
    {
        $this->sessionGuard->clear($this->request);
    }
}
