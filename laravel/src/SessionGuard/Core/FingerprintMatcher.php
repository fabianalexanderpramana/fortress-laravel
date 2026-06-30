<?php

declare(strict_types=1);

namespace SessionGuard;

final class FingerprintMatcher
{
    public static function hash(FingerprintInput $input, string $secret): string
    {
        $raw = hash_hmac('sha256', $input->payload(), $secret, true);

        return base64_encode($raw);
    }

    /**
     * @param array{hash: string, version: int, bound_at: int} $stored
     */
    public static function matches(array $stored, FingerprintInput $input, string $secret): bool
    {
        $expected = self::hash($input, $secret);

        return hash_equals($stored['hash'], $expected);
    }
}
