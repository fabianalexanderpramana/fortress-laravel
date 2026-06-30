<?php

declare(strict_types=1);

namespace SessionGuard;

/**
 * Normalized client signals used for session binding.
 */
final class FingerprintInput
{
    public function __construct(
        public readonly string $userAgent,
        public readonly string $acceptLanguage,
        public readonly string $ipSubnet
    ) {
    }

    public function payload(): string
    {
        return 'v1|'
            . $this->userAgent
            . '|'
            . $this->acceptLanguage
            . '|'
            . $this->ipSubnet;
    }
}
