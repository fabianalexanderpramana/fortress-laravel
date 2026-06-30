<?php

declare(strict_types=1);

namespace AccessGuard;

final class AccessDeniedException extends \RuntimeException
{
    public const REASON_MISSING_PERMISSION = 'missing_permission';
    public const REASON_NOT_RESOURCE_OWNER = 'not_resource_owner';
    public const REASON_INVALID_IDENTITY = 'invalid_identity';
    public const REASON_POLICY_MISSING = 'policy_missing';

    public function __construct(
        string $message,
        public readonly string $reason,
        int $code = 0,
        ?\Throwable $previous = null
    ) {
        parent::__construct($message, $code, $previous);
    }
}
