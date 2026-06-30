<?php

/**
 * Apply Secure Form configuration (array) as PHP constants.
 * Used by backend/config.php (file) and Fortress Laravel integration.
 */
final class SecureFormConfig
{
    /**
     * @param array<string, mixed> $userConfig
     */
    public static function apply(array $userConfig): void
    {
        if (!defined("SECRET_KEY")) {
            define("SECRET_KEY", (string)($userConfig["csrf"]["secret_key"] ?? "KEY_RANDOM_256BIT"));
        }

        if (!defined("SECUREFORM_LOG_ENABLED")) {
            define("SECUREFORM_LOG_ENABLED", (bool)($userConfig["log"]["enabled"] ?? false));
        }
        if (!defined("SECUREFORM_LOG_FILE")) {
            define(
                "SECUREFORM_LOG_FILE",
                (string)($userConfig["log"]["file"] ?? (__DIR__ . "/../logs/secure-form.log"))
            );
        }

        $csrfCookie = is_array($userConfig["csrf"]["cookie"] ?? null) ? $userConfig["csrf"]["cookie"] : [];
        $csrfCfg = is_array($userConfig["csrf"] ?? null) ? $userConfig["csrf"] : [];

        if (!defined("CSRF_ENABLED")) {
            define("CSRF_ENABLED", (bool)($csrfCfg["enabled"] ?? true));
        }

        if (!defined("CSRF_COOKIE_NAME")) {
            define("CSRF_COOKIE_NAME", (string)($csrfCookie["name"] ?? "csrf_cookie"));
        }
        if (!defined("CSRF_COOKIE_EXPIRES_SECONDS")) {
            define("CSRF_COOKIE_EXPIRES_SECONDS", (int)($csrfCookie["expires_seconds"] ?? 3600));
        }
        if (!defined("CSRF_COOKIE_PATH")) {
            define("CSRF_COOKIE_PATH", (string)($csrfCookie["path"] ?? "/"));
        }
        if (!defined("CSRF_COOKIE_SECURE")) {
            define("CSRF_COOKIE_SECURE", (bool)($csrfCookie["secure"] ?? false));
        }
        if (!defined("CSRF_COOKIE_HTTPONLY")) {
            define("CSRF_COOKIE_HTTPONLY", (bool)($csrfCookie["httponly"] ?? false));
        }

        $integrityCfg = is_array($userConfig["integrity"] ?? null) ? $userConfig["integrity"] : [];
        if (!defined("INTEGRITY_ENABLED")) {
            define("INTEGRITY_ENABLED", (bool)($integrityCfg["enabled"] ?? true));
        }
        if (!defined("INTEGRITY_TOKEN_MAX_AGE_SECONDS")) {
            define("INTEGRITY_TOKEN_MAX_AGE_SECONDS", (int)($integrityCfg["token_max_age_seconds"] ?? 600));
        }

        $sessionCfg = is_array($userConfig["session"] ?? null) ? $userConfig["session"] : [];
        if (!defined("SECUREFORM_SESSION_NAME")) {
            define("SECUREFORM_SESSION_NAME", (string)($sessionCfg["name"] ?? "secure_form_sid"));
        }

        $injectionCfg = is_array($userConfig["injection"] ?? null) ? $userConfig["injection"] : [];
        if (!defined("INJECTION_ENABLED")) {
            define("INJECTION_ENABLED", (bool)($injectionCfg["enabled"] ?? true));
        }
        if (!defined("INJECTION_STRICT_FIELDS")) {
            define("INJECTION_STRICT_FIELDS", (bool)($injectionCfg["strict_fields"] ?? true));
        }
        if (!defined("INJECTION_DEFAULT_MAX_LENGTH")) {
            define("INJECTION_DEFAULT_MAX_LENGTH", (int)($injectionCfg["default_max_length"] ?? 1000));
        }
        if (!defined("INJECTION_BLOCK_SQL_KEYWORDS")) {
            define("INJECTION_BLOCK_SQL_KEYWORDS", (bool)($injectionCfg["block_sql_keywords"] ?? true));
        }

        $customPatterns = $injectionCfg["blocked_patterns"] ?? [];
        if (!defined("INJECTION_BLOCKED_PATTERNS") && is_array($customPatterns) && $customPatterns !== []) {
            define("INJECTION_BLOCKED_PATTERNS", array_values(array_filter(
                array_map("strval", $customPatterns),
                static fn(string $p): bool => $p !== ""
            )));
        }
    }

    public static function loadFromFile(string $path): void
    {
        if (!is_file($path)) {
            throw new RuntimeException("Secure Form config file not found: " . $path);
        }
        /** @var array<string, mixed> $userConfig */
        $userConfig = require $path;
        self::apply($userConfig);
    }
}
