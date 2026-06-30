<?php

declare(strict_types=1);

namespace Fortress\Laravel;

use AccessGuard\AccessGuard;
use AccessGuard\PermissionEvaluator;
use Fortress\Laravel\Console\FortressInstallCommand;
use Fortress\Laravel\AccessGuard\Contracts\SubjectResolver;
use Fortress\Laravel\AccessGuard\Middleware\RequirePermission;
use Fortress\Laravel\AccessGuard\Resolvers\DefaultSubjectResolver;
use Fortress\Laravel\SecureForm\Middleware\PrepareSecureFormSession;
use Fortress\Laravel\SecureForm\Middleware\ValidateSecureForm;
use Fortress\Laravel\SecureForm\SecureFormBootstrap;
use Fortress\Laravel\SecureForm\Support\SecureFormValidationResponse;
use Fortress\Laravel\SessionGuard\Listeners\BindSessionOnLogin;
use Fortress\Laravel\SessionGuard\Listeners\ClearSessionBindingOnLogout;
use Fortress\Laravel\SessionGuard\Middleware\VerifySessionBinding;
use Fortress\Laravel\SessionGuard\SessionGuardService;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;

final class FortressServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . "/../config/access-guard.php", "access-guard");
        $this->mergeConfigFrom(__DIR__ . "/../config/secure-form.php", "secure-form");
        $this->mergeConfigFrom(__DIR__ . "/../config/session-guard.php", "session-guard");

        $this->app->singleton(PermissionEvaluator::class, function () {
            /** @var array<string, list<string>> $map */
            $map = config("access-guard.role_permissions", []);

            return new PermissionEvaluator($map);
        });

        $this->app->singleton(AccessGuard::class, function ($app) {
            return new AccessGuard($app->make(PermissionEvaluator::class));
        });

        $this->app->singleton(SubjectResolver::class, function ($app) {
            $class = config("access-guard.subject_resolver", DefaultSubjectResolver::class);

            return $app->make($class);
        });

        $this->app->singleton(SessionGuardService::class);
    }

    public function boot(Router $router): void
    {
        EncryptCookies::except($this->secureFormCookieName());

        $this->loadViewsFrom(__DIR__ . "/../resources/views", "fortress");

        $this->registerSecureFormRequestMacro();
        $this->registerSecureFormExceptionHandling();

        $this->publishes([
            __DIR__ . "/../config/access-guard.php" => config_path("access-guard.php"),
            __DIR__ . "/../config/secure-form.php" => config_path("secure-form.php"),
            __DIR__ . "/../config/session-guard.php" => config_path("session-guard.php"),
        ], "fortress-config");

        $frontend = SecureFormBootstrap::frontendPath();
        if (is_dir($frontend)) {
            $this->publishes([
                $frontend => public_path("vendor/fortress/secure-form"),
            ], "fortress-assets");
        }

        $this->loadRoutesFrom(__DIR__ . "/../routes/secure-form.php");

        $router->pushMiddlewareToGroup("web", PrepareSecureFormSession::class);

        $router->aliasMiddleware("fortress.permission", RequirePermission::class);
        $router->aliasMiddleware("fortress.secure-form", ValidateSecureForm::class);
        $router->aliasMiddleware("fortress.session-guard", VerifySessionBinding::class);

        if (config("session-guard.enabled", true)) {
            Event::listen(Login::class, BindSessionOnLogin::class);
            Event::listen(Logout::class, ClearSessionBindingOnLogout::class);
        }

        if ($this->app->runningInConsole()) {
            $this->commands([
                FortressInstallCommand::class,
            ]);
        }
    }

    /**
     * Named route URL for &lt;secure-form csrf-endpoint="..."&gt;.
     */
    public static function secureFormVerifyUrl(): string
    {
        $name = (string) config("secure-form.route.name", "fortress.secure-form.verify");

        return route($name);
    }

    private function secureFormCookieName(): string
    {
        return (string) config("secure-form.csrf.cookie.name", "csrf_cookie");
    }

    private function registerSecureFormRequestMacro(): void
    {
        Request::macro("secureFormData", function (): array {
            /** @var Request $this */
            $data = $this->attributes->get("secure_form_sanitized", []);

            return is_array($data) ? $data : [];
        });
    }

    private function registerSecureFormExceptionHandling(): void
    {
        $this->callAfterResolving(ExceptionHandler::class, function (ExceptionHandler $handler): void {
            if (method_exists($handler, "renderable")) {
                $handler->renderable(
                    static fn (\Throwable $e, Request $request) => SecureFormValidationResponse::renderException($e, $request)
                );
            }

            if (method_exists($handler, "dontReportWhen")) {
                $handler->dontReportWhen(
                    static fn (\Throwable $e): bool => $e instanceof \SecureFormValidationException
                );
            }
        });
    }
}
