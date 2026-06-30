<?php

/**
 * Pluggable session storage for CSRF / integrity state (native PHP or Laravel).
 */
interface SecureFormSessionHandler
{
    public function ensureStarted(): void;

    public function get(string $key, mixed $default = null): mixed;

    public function put(string $key, mixed $value): void;

    /** @return mixed Previous value or default when missing */
    public function pull(string $key, mixed $default = null): mixed;
}

final class NativeSecureFormSessionHandler implements SecureFormSessionHandler
{
    public function ensureStarted(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            $name = defined("SECUREFORM_SESSION_NAME")
                ? SECUREFORM_SESSION_NAME
                : "secure_form_sid";
            session_name($name);
            session_start();
        }
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $this->ensureStarted();
        return $_SESSION[$key] ?? $default;
    }

    public function put(string $key, mixed $value): void
    {
        $this->ensureStarted();
        $_SESSION[$key] = $value;
    }

    public function pull(string $key, mixed $default = null): mixed
    {
        $this->ensureStarted();
        $value = $_SESSION[$key] ?? $default;
        unset($_SESSION[$key]);
        return $value;
    }
}
