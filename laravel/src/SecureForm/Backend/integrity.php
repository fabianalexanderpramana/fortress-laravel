<?php
require_once __DIR__ . "/config.php";
require_once __DIR__ . "/logger.php";
require_once __DIR__ . "/session-store.php";

/**
 * Form integrity (parameter tampering): HMAC-signed token wrapping submitted field values.
 * Rejects POST bodies that do not exactly match values inside the token (FORTRESS Secure Form).
 */
final class Integrity {
    public const FIELD_NAME = "sf_form_integrity";

    /** @var list<string> */
    private static array $excludeFields = [
        "csrf_token",
        "_token",
        "sf_field_schema",
        self::FIELD_NAME,
    ];

    /**
     * @param array<string, mixed> $fields
     * @return array<string, string>
     */
    public static function normalizeFields(array $fields): array {
        $filtered = [];
        foreach ($fields as $key => $value) {
            if (!is_string($key) || $key === "" || self::isExcludedField($key)) {
                continue;
            }
            if (is_array($value)) {
                continue;
            }
            $filtered[$key] = (string)$value;
        }
        ksort($filtered, SORT_STRING);
        return $filtered;
    }

    public static function canonicalize(array $fields): string {
        $normalized = self::normalizeFields($fields);
        return json_encode($normalized, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    public static function sign(string $canonical, string $csrfRawToken): string {
        $key = SECRET_KEY . "." . $csrfRawToken;
        return hash_hmac("sha256", $canonical, $key);
    }

    /**
     * @param array<string, mixed> $fields
     */
    public static function buildToken(array $fields, string $csrfRawToken): string {
        $canonical = self::canonicalize($fields);
        $signature = self::sign($canonical, $csrfRawToken);
        return self::base64UrlEncode($canonical) . "." . $signature;
    }

    public static function issueToken(array $fields, string $csrfRawToken): string {
        $token = self::buildToken($fields, $csrfRawToken);
        SecureFormSession::storeIntegrityToken($csrfRawToken, $token);
        return $token;
    }

    /**
     * @param array<string, mixed> $post
     */
    public static function validatePost(array $post, string $csrfRawToken, ?string $integrityToken): bool {
        if (!(defined("INTEGRITY_ENABLED") ? INTEGRITY_ENABLED : true)) {
            return true;
        }

        if (!is_string($integrityToken) || $integrityToken === "") {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "missing_integrity_token"]);
            return false;
        }
        if ($csrfRawToken === "") {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "missing_csrf_raw"]);
            return false;
        }

        if (!str_contains($integrityToken, ".")) {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "malformed_token"]);
            return false;
        }

        [$payloadB64, $signature] = explode(".", $integrityToken, 2);
        if ($payloadB64 === "" || $signature === "") {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "malformed_token"]);
            return false;
        }

        $canonical = self::base64UrlDecode($payloadB64);
        if ($canonical === null) {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "invalid_payload_encoding"]);
            return false;
        }

        $expectedSig = self::sign($canonical, $csrfRawToken);
        if (!hash_equals($expectedSig, $signature)) {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "invalid_signature"]);
            return false;
        }

        try {
            $expectedFields = json_decode($canonical, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "invalid_payload_json"]);
            return false;
        }

        if (!is_array($expectedFields)) {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "invalid_payload_shape"]);
            return false;
        }

        $actualFields = self::extractFieldsFromPost($post);
        if (!self::fieldsMatch($expectedFields, $actualFields)) {
            SecureFormLogger::write("integrity.validate.fail", [
                "reason" => "post_mismatch",
                "expected_keys" => array_keys(self::normalizeFields($expectedFields)),
                "actual_keys" => array_keys($actualFields),
            ]);
            return false;
        }

        if (!SecureFormSession::consumeIntegrityToken($csrfRawToken, $integrityToken)) {
            SecureFormLogger::write("integrity.validate.fail", ["reason" => "session_integrity_invalid"]);
            return false;
        }

        SecureFormLogger::write("integrity.validate.ok", [
            "field_count" => count($actualFields),
        ]);
        return true;
    }

    /**
     * @param array<string, mixed> $expected
     * @param array<string, string> $actual
     */
    private static function fieldsMatch(array $expected, array $actual): bool {
        $expectedNorm = self::normalizeFields($expected);
        if (count($expectedNorm) !== count($actual)) {
            return false;
        }
        foreach ($expectedNorm as $key => $value) {
            if (!array_key_exists($key, $actual)) {
                return false;
            }
            if (!hash_equals($value, $actual[$key])) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param array<string, mixed> $post
     * @return array<string, string>
     */
    public static function extractFieldsFromPost(array $post): array {
        return self::normalizeFields($post);
    }

    public static function isExcludedField(string $name): bool {
        if (in_array($name, self::$excludeFields, true)) {
            return true;
        }
        return str_ends_with($name, "_csrf") || $name === "submit";
    }

    private static function base64UrlEncode(string $data): string {
        return rtrim(strtr(base64_encode($data), "+/", "-_"), "=");
    }

    private static function base64UrlDecode(string $data): ?string {
        $pad = strlen($data) % 4;
        if ($pad > 0) {
            $data .= str_repeat("=", 4 - $pad);
        }
        $decoded = base64_decode(strtr($data, "-_", "+/"), true);
        return $decoded === false ? null : $decoded;
    }
}
