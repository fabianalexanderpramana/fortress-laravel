<?php

declare(strict_types=1);

namespace SessionGuard;

use SessionGuard\Contracts\SessionBindingStore;

/**
 * Bind authenticated sessions to a client fingerprint (UA, language, IP subnet).
 */
final class SessionGuard
{
    /**
     * @param array{
     *   enabled?: bool,
     *   secret: string,
     *   session_key?: string,
     *   ipv4_prefix?: int,
     *   ipv6_prefix?: int,
     *   signals?: array{user_agent?: bool, accept_language?: bool, ip_subnet?: bool}
     * } $config
     */
    public static function bind(
        SessionBindingStore $store,
        FingerprintInput $input,
        array $config
    ): void {
        if (!self::isEnabled($config)) {
            return;
        }

        self::assertSecret($config);

        $store->put([
            'hash' => FingerprintMatcher::hash($input, (string) $config['secret']),
            'version' => 1,
            'bound_at' => time(),
        ]);
    }

    /**
     * @param array{
     *   enabled?: bool,
     *   secret: string,
     *   session_key?: string,
     *   ipv4_prefix?: int,
     *   ipv6_prefix?: int,
     *   signals?: array{user_agent?: bool, accept_language?: bool, ip_subnet?: bool}
     * } $config
     *
     * @throws SessionHijackException
     */
    public static function verify(
        SessionBindingStore $store,
        FingerprintInput $input,
        array $config
    ): void {
        if (!self::isEnabled($config)) {
            return;
        }

        self::assertSecret($config);

        $stored = $store->get();
        if ($stored === null) {
            return;
        }

        if (!FingerprintMatcher::matches($stored, $input, (string) $config['secret'])) {
            throw new SessionHijackException(
                'fingerprint_mismatch',
                'Session fingerprint does not match the bound client context'
            );
        }
    }

    public static function clear(SessionBindingStore $store): void
    {
        $store->forget();
    }

    public static function hasBinding(SessionBindingStore $store): bool
    {
        return $store->has();
    }

    /**
     * @param array{enabled?: bool} $config
     */
    private static function isEnabled(array $config): bool
    {
        return (bool) ($config['enabled'] ?? true);
    }

    /**
     * @param array{secret?: string} $config
     */
    private static function assertSecret(array $config): void
    {
        $secret = (string) ($config['secret'] ?? '');
        if ($secret === '') {
            throw new \InvalidArgumentException(
                'Session Guard requires a non-empty secret (e.g. APP_KEY or SESSION_GUARD_SECRET)'
            );
        }
    }
}
