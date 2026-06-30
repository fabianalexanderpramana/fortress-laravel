<?php

declare(strict_types=1);

namespace SessionGuard;

final class FingerprintCollector
{
    /**
     * @param array{
     *   ipv4_prefix?: int,
     *   ipv6_prefix?: int,
     *   signals?: array{user_agent?: bool, accept_language?: bool, ip_subnet?: bool}
     * } $options
     */
    public static function fromServer(array $server, array $options = []): FingerprintInput
    {
        $signals = $options['signals'] ?? [
            'user_agent' => true,
            'accept_language' => true,
            'ip_subnet' => true,
        ];

        $userAgent = ($signals['user_agent'] ?? true)
            ? self::normalizeUserAgent((string) ($server['HTTP_USER_AGENT'] ?? ''))
            : '';

        $acceptLanguage = ($signals['accept_language'] ?? true)
            ? self::primaryAcceptLanguage((string) ($server['HTTP_ACCEPT_LANGUAGE'] ?? ''))
            : '';

        $ip = (string) ($server['REMOTE_ADDR'] ?? '');
        $ipSubnet = ($signals['ip_subnet'] ?? true)
            ? self::ipToSubnet(
                $ip,
                (int) ($options['ipv4_prefix'] ?? 24),
                (int) ($options['ipv6_prefix'] ?? 48)
            )
            : '';

        return new FingerprintInput($userAgent, $acceptLanguage, $ipSubnet);
    }

    public static function normalizeUserAgent(string $userAgent): string
    {
        return trim($userAgent);
    }

    public static function primaryAcceptLanguage(string $header): string
    {
        $header = trim($header);
        if ($header === '') {
            return '';
        }

        if (!preg_match('/^([^,;]+)/', $header, $matches)) {
            return '';
        }

        $tag = strtolower(trim($matches[1]));
        $parts = explode('-', $tag);

        return $parts[0] ?? '';
    }

    public static function ipToSubnet(string $ip, int $ipv4Prefix = 24, int $ipv6Prefix = 48): string
    {
        if ($ip === '') {
            return '';
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return self::ipv4Subnet($ip, $ipv4Prefix);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return self::ipv6Subnet($ip, $ipv6Prefix);
        }

        return '';
    }

    private static function ipv4Subnet(string $ip, int $prefix): string
    {
        $prefix = max(0, min(32, $prefix));
        $octets = array_map('intval', explode('.', $ip));
        if (count($octets) !== 4) {
            return '';
        }

        $bits = $prefix;
        $result = [];
        foreach ($octets as $octet) {
            if ($bits >= 8) {
                $result[] = $octet;
                $bits -= 8;
                continue;
            }
            if ($bits <= 0) {
                $result[] = 0;
                continue;
            }
            $mask = (0xFF << (8 - $bits)) & 0xFF;
            $result[] = $octet & $mask;
            $bits = 0;
        }

        return implode('.', $result) . '/' . $prefix;
    }

    private static function ipv6Subnet(string $ip, int $prefix): string
    {
        $prefix = max(0, min(128, $prefix));
        $binary = @inet_pton($ip);
        if ($binary === false) {
            return '';
        }

        $fullBytes = intdiv($prefix, 8);
        $remainingBits = $prefix % 8;

        $masked = substr($binary, 0, $fullBytes);
        if ($remainingBits > 0 && $fullBytes < 16) {
            $byte = ord($binary[$fullBytes]);
            $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
            $masked .= chr($byte & $mask);
        }

        $masked = str_pad($masked, 16, "\0");

        $normalized = inet_ntop($masked);

        return ($normalized !== false ? $normalized : '') . '/' . $prefix;
    }
}
