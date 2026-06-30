<?php

return [
  /**
   * Master switch: when false, middleware fortress.secure-form passes through without validation.
   */
  "enabled" => env("SECUREFORM_ENABLED", true),

  /**
   * Optional override for Secure Form backend (default: package src/SecureForm/Backend).
   */
  "backend_path" => env("SECUREFORM_BACKEND_PATH"),

  "route" => [
    "prefix" => "fortress/secure-form",
    "middleware" => ["web"],
    "uri" => "verify",
    "name" => "fortress.secure-form.verify",
  ],

  "log" => [
    "enabled" => env("SECUREFORM_LOG_ENABLED", false),
    "file" => storage_path("logs/secure-form.log"),
  ],

  "injection" => [
    "enabled" => env("SECUREFORM_INJECTION_ENABLED", true),
    "strict_fields" => true,
    "default_max_length" => 1000,
    "block_sql_keywords" => true,
    "blocked_patterns" => [],
  ],

  "integrity" => [
    "enabled" => env("SECUREFORM_INTEGRITY_ENABLED", true),
    "token_max_age_seconds" => 600,
  ],

  "session" => [
    "name" => env("SECUREFORM_SESSION_NAME", "secure_form_sid"),
  ],

  /*
  | User-facing messages when CSRF, integrity, or injection validation fails.
  */
  "messages" => [
    "validation_failed" => env(
      "SECUREFORM_VALIDATION_MESSAGE",
      "The form could not be verified. Reload the page and try again."
    ),
    "validation_json" => env(
      "SECUREFORM_VALIDATION_JSON_MESSAGE",
      env("SECUREFORM_VALIDATION_MESSAGE", "The form could not be verified. Reload the page and try again.")
    ),
    "injection_validation_failed" => env(
      "SECUREFORM_INJECTION_MESSAGE",
      "Input contains a blocked pattern. Fix the field and submit again."
    ),
    "injection_validation_json" => env(
      "SECUREFORM_INJECTION_JSON_MESSAGE",
      env("SECUREFORM_INJECTION_MESSAGE", "Input contains a blocked pattern. Fix the field and submit again.")
    ),
    "error_key" => "secure_form",
    "injection_error_key" => "secure_form_injection",
  ],

  "csrf" => [
    "enabled" => env("SECUREFORM_CSRF_ENABLED", true),
    "secret_key" => env("SECUREFORM_SECRET", env("APP_KEY", "KEY_RANDOM_256BIT")),
    "cookie" => [
      "name" => env("SECUREFORM_CSRF_COOKIE", "csrf_cookie"),
      "expires_seconds" => 3600,
      "path" => "/",
      "secure" => env("SECUREFORM_COOKIE_SECURE", env("APP_ENV") === "production"),
      "httponly" => false,
    ],
  ],
];
