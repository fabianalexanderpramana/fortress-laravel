<?php

declare(strict_types=1);

namespace Fortress\Laravel\SecureForm\Support;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class SecureFormValidationResponse
{
    public static function message(): string
    {
        return (string) config(
            'secure-form.messages.validation_failed',
            'The form could not be verified. Reload the page and try again.'
        );
    }

    public static function jsonMessage(): string
    {
        return (string) config(
            'secure-form.messages.validation_json',
            self::message()
        );
    }

    public static function injectionMessage(): string
    {
        return (string) config(
            'secure-form.messages.injection_validation_failed',
            'Input contains a blocked pattern. Fix the field and submit again.'
        );
    }

    public static function injectionJsonMessage(): string
    {
        return (string) config(
            'secure-form.messages.injection_validation_json',
            self::injectionMessage()
        );
    }

    public static function errorKey(): string
    {
        return (string) config('secure-form.messages.error_key', 'secure_form');
    }

    public static function injectionErrorKey(): string
    {
        return (string) config('secure-form.messages.injection_error_key', 'secure_form_injection');
    }

    public static function requiresReload(\SecureFormValidationException $e): bool
    {
        return $e->reason !== 'injection_failed';
    }

    public static function failure(Request $request, int $status = 400): Response
    {
        if ($request->expectsJson()) {
            return response()->json(['message' => self::jsonMessage()], $status);
        }

        return redirect()
            ->back()
            ->withInput()
            ->withErrors([self::errorKey() => self::message()]);
    }

    public static function injectionFailure(Request $request, int $status = 400): Response
    {
        if ($request->expectsJson()) {
            return response()->json(['message' => self::injectionJsonMessage()], $status);
        }

        return redirect()
            ->back()
            ->withInput()
            ->withErrors([self::injectionErrorKey() => self::injectionMessage()]);
    }

    public static function fromException(\SecureFormValidationException $e, Request $request): Response
    {
        if ($e->reason === 'injection_failed') {
            return self::injectionFailure($request, $e->status);
        }

        return self::failure($request, $e->status);
    }

    public static function renderException(\Throwable $e, Request $request): ?Response
    {
        if (! $e instanceof \SecureFormValidationException) {
            return null;
        }

        return self::fromException($e, $request);
    }
}
