<?php

declare(strict_types=1);

namespace Fortress\Laravel\SecureForm;

use Fortress\Laravel\SecureForm\Session\LaravelSessionHandler;
use Illuminate\Http\Request;
use Illuminate\Session\Store;

final class SecureFormBootstrap
{
    private static bool $coreBooted = false;

    public static function backendPath(): string
    {
        $configured = config("secure-form.backend_path");
        if (is_string($configured) && $configured !== "" && is_dir($configured)) {
            return rtrim($configured, "\\/");
        }

        $package = __DIR__ . DIRECTORY_SEPARATOR . "Backend";
        if (is_dir($package)) {
            return $package;
        }

        throw new \RuntimeException(
            "FORTRESS Secure Form backend not found in fortress/laravel package."
        );
    }

    public static function frontendPath(): string
    {
        return dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . "resources" . DIRECTORY_SEPARATOR . "secure-form" . DIRECTORY_SEPARATOR . "frontend";
    }

    public static function bootCore(): void
    {
        if (self::$coreBooted) {
            return;
        }

        $base = self::backendPath();

        require_once $base . DIRECTORY_SEPARATOR . "config-loader.php";

        if (!defined("SECRET_KEY")) {
            /** @var array<string, mixed> $cfg */
            $cfg = config("secure-form", []);
            \SecureFormConfig::apply($cfg);
        }

        require_once $base . DIRECTORY_SEPARATOR . "logger.php";
        require_once $base . DIRECTORY_SEPARATOR . "session-handler.php";
        require_once $base . DIRECTORY_SEPARATOR . "session-store.php";
        require_once $base . DIRECTORY_SEPARATOR . "csrf.php";
        require_once $base . DIRECTORY_SEPARATOR . "integrity.php";
        require_once $base . DIRECTORY_SEPARATOR . "injection.php";
        require_once $base . DIRECTORY_SEPARATOR . "SecureFormValidationException.php";
        require_once $base . DIRECTORY_SEPARATOR . "guard.php";

        \SecureForm::useExceptions(true);

        self::$coreBooted = true;
    }

    public static function bindSession(Store $session): void
    {
        self::bootCore();
        \SecureFormSession::useHandler(new LaravelSessionHandler($session));
    }

    public static function prepareRequest(Request $request): void
    {
        self::bootCore();
        if ($request->hasSession()) {
            self::bindSession($request->session());
        }
    }
}
