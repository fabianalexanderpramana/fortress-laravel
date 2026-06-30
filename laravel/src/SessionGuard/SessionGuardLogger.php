<?php

declare(strict_types=1);

namespace Fortress\Laravel\SessionGuard;

use Illuminate\Http\Request;

final class SessionGuardLogger
{
    public static function write(string $event, array $data = [], ?Request $request = null): void
    {
        if (!self::enabled()) {
            return;
        }

        $entry = [
            'ts' => now()->format('Y-m-d H:i:s.v'),
            'event' => $event,
            'request' => self::requestContext($request),
            'data' => $data,
        ];

        $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($line)) {
            return;
        }

        $line .= PHP_EOL;
        $file = self::logFile();
        $dir = dirname($file);

        if (!is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }

        @file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
    }

    /**
     * @param array{hash: string, version: int, bound_at: int}|null $stored
     */
    public static function fingerprintContext(
        Request $request,
        string $userAgent,
        string $acceptLanguage,
        string $ipSubnet,
        string $payload,
        string $hash,
        ?array $stored = null
    ): array {
        $context = [
            'user_id' => $request->user()?->getAuthIdentifier(),
            'session_id' => $request->hasSession() ? $request->session()->getId() : null,
            'raw_ip' => $request->ip(),
            'fingerprint' => [
                'user_agent' => $userAgent,
                'accept_language' => $acceptLanguage,
                'ip_subnet' => $ipSubnet,
                'payload' => $payload,
                'hash' => $hash,
            ],
        ];

        if ($stored !== null) {
            $context['stored'] = [
                'hash' => $stored['hash'],
                'version' => $stored['version'],
                'bound_at' => $stored['bound_at'],
            ];
        }

        return $context;
    }

    private static function requestContext(?Request $request): array
    {
        if ($request === null) {
            return [
                'method' => null,
                'uri' => null,
                'ip' => null,
                'referer' => null,
            ];
        }

        return [
            'method' => $request->method(),
            'uri' => $request->getRequestUri(),
            'ip' => $request->ip(),
            'referer' => $request->headers->get('referer'),
        ];
    }

    private static function enabled(): bool
    {
        return (bool) config('session-guard.log.enabled', false);
    }

    private static function logFile(): string
    {
        $configured = config('session-guard.log.file');

        if (is_string($configured) && $configured !== '') {
            return $configured;
        }

        return storage_path('logs/session-guard.log');
    }
}
