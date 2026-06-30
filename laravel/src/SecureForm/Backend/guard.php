<?php
require_once __DIR__ . "/csrf.php";
require_once __DIR__ . "/integrity.php";
require_once __DIR__ . "/injection.php";

/**
 * One-line server-side guards for FORTRESS Secure Form submit handlers.
 *
 * Usage (three lines):
 *   SecureForm::requireCsrf();
 *   SecureForm::requireIntegrity();
 *   $data = SecureForm::requireInjection();
 *
 * Or all at once:
 *   $data = SecureForm::validatePost();
 */
final class SecureForm {
    private static ?string $csrfRaw = null;

    /** @var array<string, mixed>|null */
    private static ?array $post = null;

    /** @var array<string, mixed>|null */
    private static ?array $cookies = null;

    private static bool $throwExceptions = false;

    public static function useExceptions(bool $enabled = true): void
    {
        self::$throwExceptions = $enabled;
    }

    /**
     * @param array<string, mixed>|null $post
     * @param array<string, mixed>|null $cookies
     */
    public static function bindRequest(?array $post = null, ?array $cookies = null): void {
        self::$post = $post ?? $_POST;
        self::$cookies = $cookies ?? $_COOKIE;
        self::$csrfRaw = null;
    }

    public static function requireCsrf(): void {
        self::ensureRequest();

        if (!(defined("CSRF_ENABLED") ? CSRF_ENABLED : true)) {
            $token = self::$post["csrf_token"] ?? "";
            $raw = is_string($token) && $token !== "" ? Csrf::extractRawToken($token) : null;
            self::$csrfRaw = $raw ?? "";
            return;
        }

        $token = self::$post["csrf_token"] ?? null;
        $cookieName = defined("CSRF_COOKIE_NAME") ? CSRF_COOKIE_NAME : "csrf_cookie";
        $cookieVal = self::$cookies[$cookieName] ?? null;

        if (!Csrf::validate($token, $cookieVal)) {
            self::fail(
                403,
                "CSRF validation failed — the token may have been altered in a proxy. Reload the page.",
                "csrf_failed"
            );
        }

        self::$csrfRaw = (string)Csrf::extractRawToken((string)$token);
    }

    public static function requireIntegrity(): void {
        self::ensureRequest();

        if (!(defined("INTEGRITY_ENABLED") ? INTEGRITY_ENABLED : true)) {
            return;
        }

        if (self::$csrfRaw === null || self::$csrfRaw === "") {
            self::fail(
                500,
                "SecureForm::requireIntegrity() requires SecureForm::requireCsrf() first.",
                "integrity_failed"
            );
        }

        $integrityToken = self::$post[Integrity::FIELD_NAME] ?? null;
        if (!Integrity::validatePost(
            self::$post,
            self::$csrfRaw,
            is_string($integrityToken) ? $integrityToken : null
        )) {
            self::fail(
                400,
                "Form integrity validation failed — verify.php token is invalid or fields were changed after signing. Reload the page.",
                "integrity_failed"
            );
        }
    }

    /**
     * @param array<string, mixed> $options Passed to Injection::validatePost()
     * @return array<string, mixed> Sanitized field values
     */
    public static function requireInjection(array $options = []): array {
        self::ensureRequest();

        $result = Injection::validatePost(self::$post, $options);
        if (!$result["valid"]) {
            $detail = htmlspecialchars(implode("; ", $result["errors"]), ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8");
            self::fail(400, "Injection validation failed: " . $detail, "injection_failed");
        }

        return $result["sanitized"];
    }

    /**
     * Run CSRF, integrity, and injection validation in order.
     *
     * @param array<string, mixed>|null $post
     * @param array<string, mixed>|null $cookies
     * @param array<string, mixed> $injectionOptions
     * @return array<string, mixed> Sanitized field values
     */
    public static function validatePost(
        ?array $post = null,
        ?array $cookies = null,
        array $injectionOptions = []
    ): array {
        self::bindRequest($post, $cookies);
        self::requireCsrf();
        self::requireIntegrity();
        return self::requireInjection($injectionOptions);
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function csrfRaw(): ?string {
        return self::$csrfRaw;
    }

    private static function ensureRequest(): void {
        if (self::$post === null || self::$cookies === null) {
            self::bindRequest();
        }
    }

    private static function fail(int $status, string $message, string $reason = "unknown"): never
    {
        if (self::$throwExceptions) {
            require_once __DIR__ . "/SecureFormValidationException.php";
            throw new SecureFormValidationException($status, $message, $reason);
        }

        http_response_code($status);
        die($message);
    }
}
