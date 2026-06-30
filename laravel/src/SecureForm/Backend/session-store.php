<?php

require_once __DIR__ . "/logger.php";
require_once __DIR__ . "/session-handler.php";

/**
 * Server-side session storage for FORTRESS Secure Form (CSRF + integrity state).
 */
final class SecureFormSession
{
    private const CSRF_KEY = "sf_csrf_raw";
    private const INTEGRITY_KEY = "sf_integrity";

    private static ?SecureFormSessionHandler $handler = null;

    public static function useHandler(SecureFormSessionHandler $handler): void
    {
        self::$handler = $handler;
    }

    public static function resetHandler(): void
    {
        self::$handler = null;
    }

    private static function handler(): SecureFormSessionHandler
    {
        return self::$handler ??= new NativeSecureFormSessionHandler();
    }

    public static function start(): void
    {
        self::handler()->ensureStarted();
    }

    public static function storeCsrfRaw(string $rawToken): void
    {
        self::handler()->put(self::CSRF_KEY, $rawToken);
    }

    public static function validateCsrfRaw(string $rawToken): bool
    {
        $stored = self::handler()->get(self::CSRF_KEY, "");
        if (!is_string($stored) || $stored === "") {
            SecureFormLogger::write("session.csrf.fail", ["reason" => "no_session_csrf"]);
            return false;
        }
        if (!hash_equals($stored, $rawToken)) {
            SecureFormLogger::write("session.csrf.fail", ["reason" => "session_csrf_mismatch"]);
            return false;
        }
        return true;
    }

    public static function storeIntegrityToken(string $csrfRaw, string $integrityToken): void
    {
        self::handler()->put(self::INTEGRITY_KEY, [
            "csrf" => $csrfRaw,
            "token" => $integrityToken,
            "issued_at" => time(),
        ]);
    }

    public static function consumeIntegrityToken(string $csrfRaw, string $integrityToken): bool
    {
        $stored = self::handler()->pull(self::INTEGRITY_KEY);
        if (!is_array($stored)) {
            SecureFormLogger::write("session.integrity.fail", ["reason" => "no_session_integrity"]);
            return false;
        }

        $maxAge = defined("INTEGRITY_TOKEN_MAX_AGE_SECONDS")
            ? INTEGRITY_TOKEN_MAX_AGE_SECONDS
            : 600;

        $issuedAt = (int)($stored["issued_at"] ?? 0);
        if ($issuedAt > 0 && (time() - $issuedAt) > $maxAge) {
            SecureFormLogger::write("session.integrity.fail", ["reason" => "integrity_expired"]);
            return false;
        }

        $storedCsrf = (string)($stored["csrf"] ?? "");
        $storedToken = (string)($stored["token"] ?? "");

        if ($storedCsrf === "" || $storedToken === "") {
            SecureFormLogger::write("session.integrity.fail", ["reason" => "empty_session_integrity"]);
            return false;
        }
        if (!hash_equals($storedCsrf, $csrfRaw)) {
            SecureFormLogger::write("session.integrity.fail", ["reason" => "session_csrf_mismatch"]);
            return false;
        }
        if (!hash_equals($storedToken, $integrityToken)) {
            SecureFormLogger::write("session.integrity.fail", ["reason" => "session_token_mismatch"]);
            return false;
        }

        SecureFormLogger::write("session.integrity.ok", []);
        return true;
    }
}
