<?php
require_once __DIR__ . "/config.php";
require_once __DIR__ . "/integrity.php";
require_once __DIR__ . "/logger.php";

/**
 * Injection-oriented validation (OWASP A05:2025) for FORTRESS Secure Form posts.
 * Separate from csrf.php — runs on submit, not on token issuance.
 */
final class Injection {
    private const SCHEMA_FIELD = "sf_field_schema";

    /** @var array<string, string> */
    private static array $ruleAliases = [
        "string" => "text",
        "str" => "text",
        "alpha" => "alnum",
        "numeric" => "int",
        "integer" => "int",
        "mail" => "email",
    ];

    /**
     * @param array<string, mixed> $post
     * @param array<string, mixed> $options
     * @return array{valid: bool, errors: array<string, string>, sanitized: array<string, mixed>}
     */
    public static function validatePost(array $post, array $options = []): array {
        if (!(defined("INJECTION_ENABLED") ? INJECTION_ENABLED : true)) {
            return ["valid" => true, "errors" => [], "sanitized" => self::stripInternalFields($post)];
        }

        $exclude = $options["exclude"] ?? [
            "csrf_token",
            "_token", // Laravel CSRF (injected when layout has meta csrf-token)
            self::SCHEMA_FIELD,
            Integrity::FIELD_NAME,
        ];
        if (!is_array($exclude)) {
            $exclude = ["csrf_token", "_token", self::SCHEMA_FIELD, Integrity::FIELD_NAME];
        }

        $schema = $options["schema"] ?? null;
        if ($schema === null && isset($post[self::SCHEMA_FIELD])) {
            $schema = self::decodeSchema((string)$post[self::SCHEMA_FIELD]);
        }
        if ($schema === null) {
            $schema = self::inferSchemaFromPost($post, $exclude);
        }

        $strict = (bool)($options["strict_fields"]
            ?? (defined("INJECTION_STRICT_FIELDS") ? INJECTION_STRICT_FIELDS : true));

        $errors = [];
        $sanitized = [];

        foreach ($schema as $field => $rule) {
            if (!is_string($field) || $field === "") {
                continue;
            }
            if (!is_array($rule)) {
                $rule = ["type" => "text"];
            }

            $present = array_key_exists($field, $post);
            $required = (bool)($rule["required"] ?? false);

            if (!$present) {
                if ($required) {
                    $errors[$field] = "This field is required.";
                }
                continue;
            }

            $value = $post[$field];
            if (is_array($value)) {
                $errors[$field] = "Invalid field format.";
                continue;
            }

            $result = self::validateField($field, $value, $rule);
            if (!$result["valid"]) {
                $errors[$field] = $result["error"];
                continue;
            }
            $sanitized[$field] = $result["value"];
        }

        if ($strict) {
            foreach ($post as $key => $_unused) {
                if (!is_string($key) || in_array($key, $exclude, true)) {
                    continue;
                }
                if (!array_key_exists($key, $schema)) {
                    $errors[$key] = "Field is not allowed.";
                }
            }
        }

        $valid = $errors === [];
        SecureFormLogger::write($valid ? "injection.validate.ok" : "injection.validate.fail", [
            "errors" => $errors,
            "field_count" => count($schema),
            "strict" => $strict,
        ]);

        return [
            "valid" => $valid,
            "errors" => $errors,
            "sanitized" => $sanitized,
        ];
    }

    /**
     * @return array{valid: bool, error: string, value: mixed}
     */
    public static function validateField(string $name, mixed $value, array $rule): array {
        $type = self::normalizeRuleType((string)($rule["type"] ?? "text"));
        $maxLength = (int)($rule["maxLength"] ?? $rule["maxlength"]
            ?? (defined("INJECTION_DEFAULT_MAX_LENGTH") ? INJECTION_DEFAULT_MAX_LENGTH : 1000));

        if ($value === null) {
            $value = "";
        }
        if (!is_scalar($value)) {
            return ["valid" => false, "error" => "Invalid field value.", "value" => null];
        }

        $str = trim((string)$value);

        if ($str === "" && !($rule["allowEmpty"] ?? false)) {
            $required = (bool)($rule["required"] ?? false);
            if ($required) {
                return ["valid" => false, "error" => "This field is required.", "value" => null];
            }
            return ["valid" => true, "error" => "", "value" => ""];
        }

        if ($maxLength > 0 && strlen($str) > $maxLength) {
            return [
                "valid" => false,
                "error" => "Maximum length is {$maxLength} characters.",
                "value" => null,
            ];
        }

        if (self::containsBlockedPattern($str, $type)) {
            return [
                "valid" => false,
                "error" => "Input matches a blocked injection pattern.",
                "value" => null,
            ];
        }

        $format = self::validateByType($str, $type, $rule);
        if (!$format["valid"]) {
            return ["valid" => false, "error" => $format["error"], "value" => null];
        }

        return ["valid" => true, "error" => "", "value" => $format["value"]];
    }

    public static function schemaFieldName(): string {
        return self::SCHEMA_FIELD;
    }

    /**
     * @param array<string, mixed> $post
     * @return array<string, array<string, mixed>>
     */
    public static function inferSchemaFromPost(array $post, array $exclude = []): array {
        $schema = [];
        foreach ($post as $key => $value) {
            if (!is_string($key) || in_array($key, $exclude, true)) {
                continue;
            }
            if (is_array($value)) {
                continue;
            }
            $schema[$key] = ["type" => "text", "required" => false];
        }
        return $schema;
    }

    /**
     * @return array<string, array<string, mixed>>|null
     */
    public static function decodeSchema(string $raw): ?array {
        if ($raw === "") {
            return null;
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            SecureFormLogger::write("injection.schema.invalid_json", ["raw_length" => strlen($raw)]);
            return null;
        }
        $schema = [];
        foreach ($decoded as $field => $rule) {
            if (!is_string($field) || $field === "" || !is_array($rule)) {
                continue;
            }
            $schema[$field] = $rule;
        }
        return $schema ?: null;
    }

    /**
     * @param array<string, mixed> $post
     * @return array<string, mixed>
     */
    public static function stripInternalFields(array $post): array {
        unset(
            $post[self::SCHEMA_FIELD],
            $post["csrf_token"],
            $post["_token"],
            $post[Integrity::FIELD_NAME]
        );
        return $post;
    }

    public static function escapeHtml(string $value): string {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8");
    }

    private static function normalizeRuleType(string $type): string {
        $type = strtolower(trim($type));
        return self::$ruleAliases[$type] ?? $type;
    }

    private static function containsBlockedPattern(string $value, string $type): bool {
        if ($value === "") {
            return false;
        }

        $patterns = defined("INJECTION_BLOCKED_PATTERNS")
            ? INJECTION_BLOCKED_PATTERNS
            : self::defaultBlockedPatterns();

        foreach ($patterns as $pattern) {
            if (@preg_match($pattern, $value) === 1) {
                return true;
            }
        }

        if ((defined("INJECTION_BLOCK_SQL_KEYWORDS") ? INJECTION_BLOCK_SQL_KEYWORDS : true)
            && $type !== "password"
        ) {
            if (preg_match(
                '/\b(union\s+all\s+select|union\s+select|select\s+.+\s+from|insert\s+into|update\s+.+\s+set|delete\s+from|drop\s+(table|database)|alter\s+table|truncate\s+table|exec(\s|ute)|xp_cmdshell)\b/i',
                $value
            ) === 1) {
                return true;
            }
        }

        return false;
    }

    /** @return list<string> */
    private static function defaultBlockedPatterns(): array {
        return [
            // SQL / DB injection
            '/(\b(or|and)\b\s*[\w\'"]+\s*(=|like)\s*[\w\'"]+)/i',
            '/(--|#|\/\*|\*\/)/',
            '/(\'\s*;\s*|\")\s*;\s*/',
            '/\b(sleep|benchmark|waitfor\s+delay|pg_sleep)\s*\(/i',
            // XSS (stored/reflected)
            '/<\s*script\b/i',
            '/\bjavascript\s*:/i',
            '/\bon\w+\s*=/i',
            '/<\s*(iframe|object|embed|svg|math)\b/i',
            '/data\s*:\s*text\/html/i',
            // OS / shell command injection
            '/(\|\||&&)/',
            '/[`$]/',
            '/\$\s*\(/',
            '/\b(cmd|powershell|bash|sh)\b\s*(\/|\s)/i',
        ];
    }

    /**
     * @param array<string, mixed> $rule
     * @return array{valid: bool, error: string, value: mixed}
     */
    private static function validateByType(string $str, string $type, array $rule): array {
        return match ($type) {
            "alnum" => self::matchRegex(
                $str,
                '/^[a-zA-Z0-9]+$/',
                "Only letters and numbers are allowed."
            ),
            "slug" => self::matchRegex(
                $str,
                '/^[a-z0-9]+(?:-[a-z0-9]+)*$/',
                "Invalid slug format."
            ),
            "name" => self::matchRegex(
                $str,
                '/^[\p{L}\p{M}\s\'.\-]{1,200}$/u',
                "Invalid name format."
            ),
            "email" => filter_var($str, FILTER_VALIDATE_EMAIL) !== false
                ? ["valid" => true, "error" => "", "value" => $str]
                : ["valid" => false, "error" => "Invalid email format.", "value" => null],
            "int" => self::validateInt($str, $rule),
            "float" => is_numeric($str) && preg_match('/^-?\d+(\.\d+)?$/', $str) === 1
                ? ["valid" => true, "error" => "", "value" => $str]
                : ["valid" => false, "error" => "Invalid decimal number format.", "value" => null],
            "url" => filter_var($str, FILTER_VALIDATE_URL) !== false
                ? ["valid" => true, "error" => "", "value" => $str]
                : ["valid" => false, "error" => "Invalid URL format.", "value" => null],
            "tel" => self::matchRegex(
                $str,
                '/^\+?[0-9\s\-()]{6,20}$/',
                "Invalid phone number format."
            ),
            "password" => (strlen($str) >= (int)($rule["minLength"] ?? 8))
                ? ["valid" => true, "error" => "", "value" => $str]
                : ["valid" => false, "error" => "Password must be at least 8 characters.", "value" => null],
            "hidden" => self::matchRegex(
                $str,
                '/^[a-zA-Z0-9_\-]+$/',
                "Invalid hidden field format."
            ),
            "textarea", "text" => self::matchRegex(
                $str,
                '/^[\p{L}\p{N}\p{P}\p{Zs}\r\n]+$/u',
                "Disallowed characters in text field."
            ),
            default => self::matchRegex(
                $str,
                '/^[\p{L}\p{N}\p{P}\p{Zs}]+$/u',
                "Disallowed characters."
            ),
        };
    }

    /**
     * @param array<string, mixed> $rule
     * @return array{valid: bool, error: string, value: mixed}
     */
    private static function validateInt(string $str, array $rule): array {
        if (!preg_match('/^-?\d+$/', $str)) {
            return ["valid" => false, "error" => "Invalid integer format.", "value" => null];
        }
        $int = (int)$str;
        if (isset($rule["min"]) && $int < (int)$rule["min"]) {
            return ["valid" => false, "error" => "Value is below the minimum.", "value" => null];
        }
        if (isset($rule["max"]) && $int > (int)$rule["max"]) {
            return ["valid" => false, "error" => "Value is above the maximum.", "value" => null];
        }
        return ["valid" => true, "error" => "", "value" => $int];
    }

    /**
     * @return array{valid: bool, error: string, value: mixed}
     */
    private static function matchRegex(string $str, string $pattern, string $error): array {
        if (preg_match($pattern, $str) === 1) {
            return ["valid" => true, "error" => "", "value" => $str];
        }
        return ["valid" => false, "error" => $error, "value" => null];
    }
}
