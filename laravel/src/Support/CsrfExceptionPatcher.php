<?php

declare(strict_types=1);

namespace Fortress\Laravel\Support;

final class CsrfExceptionPatcher
{
    private const EXCEPTION_PATH = 'fortress/secure-form/*';

    public static function apply(string $basePath): bool
    {
        if (self::patchBootstrapApp($basePath)) {
            return true;
        }

        return self::patchVerifyCsrfTokenMiddleware($basePath);
    }

    private static function patchBootstrapApp(string $basePath): bool
    {
        $bootstrap = $basePath . DIRECTORY_SEPARATOR . 'bootstrap' . DIRECTORY_SEPARATOR . 'app.php';

        if (! is_file($bootstrap)) {
            return false;
        }

        $contents = (string) file_get_contents($bootstrap);

        if (! str_contains($contents, 'Application::configure')) {
            return false;
        }

        if (str_contains($contents, self::EXCEPTION_PATH)) {
            return true;
        }

        if (preg_match('/validateCsrfTokens\s*\(\s*except\s*:\s*\[(.*?)\]/s', $contents, $matches)) {
            $existing = trim($matches[1]);
            $entry = self::quotedExceptionPath();
            $replacement = $existing === ''
                ? "validateCsrfTokens(except: [\n            {$entry},\n        ]"
                : "validateCsrfTokens(except: [{$existing},\n            {$entry},\n        ]";

            $updated = preg_replace(
                '/validateCsrfTokens\s*\(\s*except\s*:\s*\[(.*?)\]/s',
                $replacement,
                $contents,
                1
            );

            if (is_string($updated)) {
                file_put_contents($bootstrap, $updated);

                return true;
            }
        }

        $needle = '->withMiddleware(function (Middleware $middleware) {';
        $insert = $needle . PHP_EOL
            . '        $middleware->validateCsrfTokens(except: [' . PHP_EOL
            . '            ' . self::quotedExceptionPath() . ',' . PHP_EOL
            . '        ]);' . PHP_EOL;

        if (! str_contains($contents, $needle)) {
            return false;
        }

        file_put_contents($bootstrap, str_replace($needle, $insert, $contents));

        return true;
    }

    private static function patchVerifyCsrfTokenMiddleware(string $basePath): bool
    {
        $middleware = $basePath . DIRECTORY_SEPARATOR . 'app' . DIRECTORY_SEPARATOR . 'Http'
            . DIRECTORY_SEPARATOR . 'Middleware' . DIRECTORY_SEPARATOR . 'VerifyCsrfToken.php';

        if (! is_file($middleware)) {
            return false;
        }

        $contents = (string) file_get_contents($middleware);

        if (str_contains($contents, self::EXCEPTION_PATH)) {
            return true;
        }

        if (preg_match('/protected\s+\$except\s*=\s*\[(.*?)\];/s', $contents, $matches)) {
            $existing = trim($matches[1]);
            $entry = self::quotedExceptionPath();
            $replacement = $existing === ''
                ? "protected \$except = [\n        {$entry},\n    ];"
                : "protected \$except = [{$existing},\n        {$entry},\n    ];";

            $updated = preg_replace(
                '/protected\s+\$except\s*=\s*\[(.*?)\];/s',
                $replacement,
                $contents,
                1
            );

            if (is_string($updated)) {
                file_put_contents($middleware, $updated);

                return true;
            }
        }

        return false;
    }

    private static function quotedExceptionPath(): string
    {
        return "'" . self::EXCEPTION_PATH . "'";
    }
}
