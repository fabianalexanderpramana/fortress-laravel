<?php

declare(strict_types=1);

namespace Fortress\Laravel\SecureForm\Middleware;

use Closure;
use Fortress\Laravel\SecureForm\SecureFormBootstrap;
use Fortress\Laravel\SecureForm\Support\SecureFormValidationResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class ValidateSecureForm
{
    public function handle(Request $request, Closure $next): Response
    {
        if (! config("secure-form.enabled", true)) {
            $request->attributes->set("secure_form_sanitized", $request->all());

            return $next($request);
        }

        SecureFormBootstrap::prepareRequest($request);

        try {
            \SecureForm::bindRequest($request->all(), $request->cookies->all());
            $sanitized = \SecureForm::validatePost();
        } catch (\SecureFormValidationException $e) {
            return SecureFormValidationResponse::fromException($e, $request);
        }

        $request->attributes->set("secure_form_sanitized", $sanitized);

        return $next($request);
    }
}
