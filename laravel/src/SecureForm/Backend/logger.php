<?php

final class SecureFormLogger {
    private static function enabled(): bool {
        return defined("SECUREFORM_LOG_ENABLED") ? (bool)SECUREFORM_LOG_ENABLED : false;
    }

    private static function logFile(): string {
        if (defined("SECUREFORM_LOG_FILE") && (string)SECUREFORM_LOG_FILE !== "") {
            return (string)SECUREFORM_LOG_FILE;
        }
        return __DIR__ . "/../logs/secure-form.log";
    }

    private static function nowTimestamp(): string {
        $dt = new DateTimeImmutable("now");
        return $dt->format("Y-m-d H:i:s.v");
    }

    public static function write(string $event, array $data = []): void {
        if (!self::enabled()) return;

        $entry = [
            "ts" => self::nowTimestamp(),
            "event" => $event,
            "request" => [
                "method" => $_SERVER["REQUEST_METHOD"] ?? null,
                "uri" => $_SERVER["REQUEST_URI"] ?? null,
                "ip" => $_SERVER["REMOTE_ADDR"] ?? null,
                "referer" => $_SERVER["HTTP_REFERER"] ?? null,
            ],
            "data" => $data,
        ];

        $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($line)) return;
        $line .= PHP_EOL;

        $file = self::logFile();
        $dir = dirname($file);
        if (!is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        @file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
    }
}

