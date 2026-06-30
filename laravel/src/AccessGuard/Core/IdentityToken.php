<?php

declare(strict_types=1);

namespace AccessGuard;

/**
 * HMAC-signed identity payload (not encryption). Mitigates trivial forgery of user_id in the client.
 * Prefer HttpOnly session cookies for browser apps; this format works for Authorization: Bearer or custom headers.
 */
final class IdentityToken
{
    private const VERSION = 1;

    /**
     * @param list<string> $roles Optional snapshot; reload from DB on each request if roles change often.
     * @param array<string, mixed> $attributes Serialized keys must be string-safe; keep small.
     */
    public static function issue(
        Subject $subject,
        string $secret,
        int $ttlSeconds,
        ?string $issuer = null,
        array $attributes = []
    ): string {
        if ($secret === '') {
            throw new \InvalidArgumentException('IdentityToken: secret must be non-empty');
        }
        if ($ttlSeconds < 1) {
            throw new \InvalidArgumentException('IdentityToken: ttlSeconds must be >= 1');
        }
        $now = \time();
        $payload = [
            'v' => self::VERSION,
            'sub' => $subject->userId,
            'roles' => \array_values($subject->roles),
            'perms' => \array_values($subject->permissions),
            'tenant' => $subject->tenantId,
            'attr' => $attributes,
            'iat' => $now,
            'exp' => $now + $ttlSeconds,
        ];
        if ($issuer !== null && $issuer !== '') {
            $payload['iss'] = $issuer;
        }
        $json = \json_encode($payload, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);
        $body = self::b64urlEncode($json);
        $sig = self::sign($secret, $body);
        return $body . '.' . $sig;
    }

    public static function parse(string $token, string $secret, int $leewaySeconds = 5): ?Subject
    {
        if ($secret === '' || $token === '') {
            return null;
        }
        $parts = \explode('.', $token, 2);
        if (\count($parts) !== 2) {
            return null;
        }
        [$body, $sig] = $parts;
        $expected = self::sign($secret, $body);
        if (!\hash_equals($expected, $sig)) {
            return null;
        }
        $json = self::b64urlDecode($body);
        if ($json === null) {
            return null;
        }
        try {
            /** @var array<string, mixed> $data */
            $data = \json_decode($json, true, 512, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        if (($data['v'] ?? null) !== self::VERSION) {
            return null;
        }
        $sub = isset($data['sub']) ? (string)$data['sub'] : '';
        if ($sub === '') {
            return null;
        }
        $exp = isset($data['exp']) ? (int)$data['exp'] : 0;
        $now = \time();
        if ($exp < ($now - \max(0, $leewaySeconds))) {
            return null;
        }
        $roles = isset($data['roles']) && \is_array($data['roles'])
            ? \array_values(\array_map('strval', $data['roles']))
            : [];
        $perms = isset($data['perms']) && \is_array($data['perms'])
            ? \array_values(\array_map('strval', $data['perms']))
            : [];
        $tenant = isset($data['tenant']) && (\is_string($data['tenant']) || $data['tenant'] === null)
            ? ($data['tenant'] !== null ? (string)$data['tenant'] : null)
            : null;
        $attr = isset($data['attr']) && \is_array($data['attr']) ? $data['attr'] : [];

        return new Subject($sub, $roles, $perms, $tenant, $attr);
    }

    private static function sign(string $secret, string $body): string
    {
        $raw = \hash_hmac('sha256', $body, $secret, true);
        return self::b64urlEncode($raw);
    }

    private static function b64urlEncode(string $binary): string
    {
        return \rtrim(\strtr(\base64_encode($binary), '+/', '-_'), '=');
    }

    private static function b64urlDecode(string $b64): ?string
    {
        $pad = \strlen($b64) % 4;
        if ($pad > 0) {
            $b64 .= \str_repeat('=', 4 - $pad);
        }
        $bin = \base64_decode(\strtr($b64, '-_', '+/'), true);
        return $bin === false ? null : $bin;
    }
}
