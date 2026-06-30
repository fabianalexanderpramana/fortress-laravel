<?php

declare(strict_types=1);

namespace SessionGuard;

final class SessionHijackException extends \RuntimeException
{
    public function __construct(
        private readonly string $reason,
        string $message = "Session binding verification failed"
    ) {
        parent::__construct($message);
    }

    public function reason(): string
    {
        return $this->reason;
    }
}
