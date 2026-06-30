<?php

/**
 * Thrown by SecureForm guard when {@see SecureForm::useExceptions()} is enabled (Laravel).
 */
final class SecureFormValidationException extends Exception
{
    public function __construct(
        public readonly int $status,
        string $message,
        public readonly string $reason = 'unknown',
    ) {
        parent::__construct($message, $status);
    }
}
