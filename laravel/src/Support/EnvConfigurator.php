<?php

declare(strict_types=1);

namespace Fortress\Laravel\Support;

final class EnvConfigurator
{
    private const LEGACY_SESSION_GUARD_KEY = 'FORTRESS_SESSION_GUARD';

    /**
     * @return array<string, string>
     */
    public static function defaultVariables(string $appEnv = 'local'): array
    {
        $production = strtolower($appEnv) === 'production';

        return [
            'ACCESS_GUARD_SECRET' => self::randomSecret(),
            'SECUREFORM_SECRET' => self::randomSecret(),
            'SECUREFORM_COOKIE_SECURE' => $production ? 'true' : 'false',
            'SESSION_GUARD_ENABLED' => 'true',
            'SECUREFORM_ENABLED' => 'true',
            'SECUREFORM_CSRF_ENABLED' => 'true',
            'SECUREFORM_INTEGRITY_ENABLED' => 'true',
            'SECUREFORM_INJECTION_ENABLED' => 'true',
            'SESSION_GUARD_LOG_ENABLED' => 'false',
            'SECUREFORM_LOG_ENABLED' => 'false',
        ];
    }

    /**
     * @param  array<string, string>  $variables
     */
    public static function apply(string $envPath, array $variables): void
    {
        if (! is_file($envPath)) {
            $example = dirname($envPath) . DIRECTORY_SEPARATOR . '.env.example';
            if (is_file($example)) {
                copy($example, $envPath);
            } else {
                file_put_contents($envPath, '');
            }
        }

        $contents = (string) file_get_contents($envPath);
        $contents = self::migrateLegacySessionGuardKey($contents);

        foreach ($variables as $key => $value) {
            if (self::hasNonEmptyValue($contents, $key)) {
                continue;
            }

            $contents = self::setVariable($contents, $key, $value);
        }

        file_put_contents($envPath, rtrim($contents) . PHP_EOL);
    }

    private static function migrateLegacySessionGuardKey(string $contents): string
    {
        if (! preg_match('/^' . preg_quote(self::LEGACY_SESSION_GUARD_KEY, '/') . '=(.*)$/m', $contents, $matches)) {
            return $contents;
        }

        $legacyValue = trim($matches[1]);

        if (! preg_match('/^SESSION_GUARD_ENABLED=/m', $contents)) {
            $contents = preg_replace(
                '/^' . preg_quote(self::LEGACY_SESSION_GUARD_KEY, '/') . '=.*$/m',
                'SESSION_GUARD_ENABLED=' . $legacyValue,
                $contents,
                1
            ) ?? $contents;
        } else {
            $contents = preg_replace(
                '/^' . preg_quote(self::LEGACY_SESSION_GUARD_KEY, '/') . '=.*\R?/m',
                '',
                $contents,
                1
            ) ?? $contents;
        }

        return $contents;
    }

    private static function hasNonEmptyValue(string $contents, string $key): bool
    {
        if (! preg_match('/^' . preg_quote($key, '/') . '=(.*)$/m', $contents, $matches)) {
            return false;
        }

        return trim($matches[1]) !== '';
    }

    private static function setVariable(string $contents, string $key, string $value): string
    {
        $pattern = '/^' . preg_quote($key, '/') . '=.*/m';

        if (preg_match($pattern, $contents)) {
            return preg_replace($pattern, $key . '=' . $value, $contents, 1) ?? $contents;
        }

        if ($contents !== '' && ! str_ends_with($contents, "\n")) {
            $contents .= PHP_EOL;
        }

        if (! str_contains($contents, '# FORTRESS')) {
            $contents .= PHP_EOL . '# FORTRESS' . PHP_EOL;
        }

        return $contents . $key . '=' . $value . PHP_EOL;
    }

    private static function randomSecret(): string
    {
        return bin2hex(random_bytes(32));
    }
}
