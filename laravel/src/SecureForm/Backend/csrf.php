<?php
require_once __DIR__ . "/config.php";
require_once __DIR__ . "/logger.php";
require_once __DIR__ . "/session-store.php";

/**
 * CSRF Prevention: Signed Double-Submit Cookie
 * Cookie and hidden input contain token.signature (HMAC-SHA256).
 */
class Csrf {
    /**
     * @var callable(string, string, array{expires: int, path: string, secure: bool, httponly: bool}): void|null
     */
    private static $cookieEmitter = null;

    /**
     * Override cookie emission (e.g. Laravel Response::cookie).
     *
     * @param callable(string, string, array{expires: int, path: string, secure: bool, httponly: bool}): void|null $emitter
     */
    public static function setCookieEmitter(?callable $emitter): void
    {
        self::$cookieEmitter = $emitter;
    }

    public static function createRawToken(): string
    {
        $token = bin2hex(random_bytes(32));
        SecureFormSession::storeCsrfRaw($token);
        SecureFormLogger::write("csrf.createRawToken.done", ["token" => $token]);
        return $token;
    }

    /**
     * @return array{name: string, value: string, expires: int, path: string, secure: bool, httponly: bool}
     */
    public static function cookieOptionsForSigned(string $signed): array
    {
        return [
            "name" => defined("CSRF_COOKIE_NAME") ? CSRF_COOKIE_NAME : "csrf_cookie",
            "value" => $signed,
            "expires" => time() + (defined("CSRF_COOKIE_EXPIRES_SECONDS") ? CSRF_COOKIE_EXPIRES_SECONDS : 3600),
            "path" => defined("CSRF_COOKIE_PATH") ? CSRF_COOKIE_PATH : "/",
            "secure" => defined("CSRF_COOKIE_SECURE") ? CSRF_COOKIE_SECURE : false,
            "httponly" => defined("CSRF_COOKIE_HTTPONLY") ? CSRF_COOKIE_HTTPONLY : false,
        ];
    }

    public static function emitSignedCookie(string $signed): void
    {
        $opts = self::cookieOptionsForSigned($signed);

        if (self::$cookieEmitter !== null) {
            (self::$cookieEmitter)($opts["name"], $opts["value"], $opts);
            SecureFormLogger::write("csrf.emitSignedCookie.custom", [
                "cookie_name" => $opts["name"],
            ]);
            return;
        }

        setcookie($opts["name"], $opts["value"], [
            "expires" => $opts["expires"],
            "path" => $opts["path"],
            "secure" => $opts["secure"],
            "httponly" => $opts["httponly"],
        ]);

        SecureFormLogger::write("csrf.generateToken.cookie_set", [
            "cookie_name" => $opts["name"],
            "cookie_value" => $signed,
        ]);
    }

    public static function generateToken(): string
    {
        $token = self::createRawToken();
        $signed = self::signToken($token);
        self::emitSignedCookie($signed);
        SecureFormLogger::write("csrf.generateToken.done", ["token" => $token]);
        return $token;
    }

    public static function signToken(string $token): string {
        $signature = hash_hmac("sha256", $token, SECRET_KEY);
        return $token . "." . $signature;
    }

    public static function validate($token, $cookie): bool {
        if (!is_string($token) || $token === "" || !is_string($cookie) || $cookie === "") {
            SecureFormLogger::write("csrf.validate.fail", ["reason" => "missing_token_or_cookie"]);
            return false;
        }

        SecureFormLogger::write("csrf.validate.start", [
            "token_input" => $token,
            "cookie_present" => true,
            "cookie_value" => $cookie,
        ]);

        $postRaw = self::verifySigned($token);
        $cookieRaw = self::verifySigned($cookie);

        if ($postRaw === null) {
            SecureFormLogger::write("csrf.validate.fail", ["reason" => "invalid_post_signature"]);
            return false;
        }
        if ($cookieRaw === null) {
            SecureFormLogger::write("csrf.validate.fail", ["reason" => "invalid_cookie_signature"]);
            return false;
        }
        if (!hash_equals($postRaw, $cookieRaw)) {
            SecureFormLogger::write("csrf.validate.fail", [
                "reason" => "token_cookie_mismatch",
                "post_token" => $postRaw,
                "cookie_token" => $cookieRaw,
            ]);
            return false;
        }

        if (!SecureFormSession::validateCsrfRaw($postRaw)) {
            SecureFormLogger::write("csrf.validate.fail", ["reason" => "session_csrf_invalid"]);
            return false;
        }

        SecureFormLogger::write("csrf.validate.ok", [
            "reason" => "signed_double_submit",
            "token" => $postRaw,
        ]);
        return true;
    }

    public static function extractRawToken(string $signed): ?string {
        return self::verifySigned($signed);
    }

    /**
     * Post page-load check: cookie + (optional) signed_token from JSON must match and be registered in session.
     */
    public static function validateSetup(?string $signedTokenFromClient, ?string $cookieValue = null): bool {
        $cookieName = defined("CSRF_COOKIE_NAME") ? CSRF_COOKIE_NAME : "csrf_cookie";
        $cookie = $cookieValue ?? ($_COOKIE[$cookieName] ?? "");

        if ($signedTokenFromClient !== null && $signedTokenFromClient !== "") {
            if (!hash_equals($cookie, $signedTokenFromClient)) {
                SecureFormLogger::write("csrf.setup.fail", ["reason" => "cookie_json_mismatch"]);
                return false;
            }
        }

        $raw = self::extractRawToken($cookie);
        if ($raw === null) {
            SecureFormLogger::write("csrf.setup.fail", ["reason" => "invalid_cookie_signature"]);
            return false;
        }

        if (!SecureFormSession::validateCsrfRaw($raw)) {
            SecureFormLogger::write("csrf.setup.fail", ["reason" => "session_csrf_invalid"]);
            return false;
        }

        SecureFormLogger::write("csrf.setup.ok", ["token" => $raw]);
        return true;
    }

    private static function verifySigned(string $signed): ?string {
        if (!str_contains($signed, ".")) {
            return null;
        }
        $parts = explode(".", $signed, 2);
        if (count($parts) !== 2) {
            return null;
        }
        [$rawToken, $sig] = $parts;
        if ($rawToken === "") {
            return null;
        }
        $check = hash_hmac("sha256", $rawToken, SECRET_KEY);
        if (!hash_equals($check, $sig)) {
            return null;
        }
        return $rawToken;
    }
}
