<?php

declare(strict_types=1);

namespace Fortress\Laravel\SecureForm\Http\Controllers;

use Fortress\Laravel\SecureForm\SecureFormBootstrap;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Symfony\Component\HttpFoundation\Cookie;

final class VerifyController extends Controller
{
    public function __invoke(Request $request): JsonResponse
    {
        SecureFormBootstrap::prepareRequest($request);

        if ($request->isMethod("POST") && $request->query("sign_integrity")) {
            return $this->signIntegrity($request);
        }

        if ($request->query("validate_setup")) {
            return $this->validateSetup($request);
        }

        if ($request->query("get_token")) {
            return $this->getToken();
        }

        return response()->json(["error" => "unknown_action"], 400);
    }

    private function getToken(): JsonResponse
    {
        \SecureFormLogger::write("verify.get_token.request", []);

        $token = \Csrf::createRawToken();
        $signed = \Csrf::signToken($token);
        $opts = \Csrf::cookieOptionsForSigned($signed);

        $response = response()->json([
            "token" => $token,
            "signed_token" => $signed,
        ]);

        \SecureFormLogger::write("verify.get_token.response", [
            "token" => $token,
            "signed_token" => $signed,
        ]);

        return $this->withCsrfCookie($response, $opts);
    }

    private function signIntegrity(Request $request): JsonResponse
    {
        $post = $request->all();
        $token = $post["csrf_token"] ?? "";
        $cookieName = defined("CSRF_COOKIE_NAME") ? CSRF_COOKIE_NAME : "csrf_cookie";
        $cookieVal = $request->cookie($cookieName, "");

        if (!\Csrf::validate($token, $cookieVal)) {
            return response()->json(["error" => "csrf_invalid"], 403);
        }

        $csrfRaw = \Csrf::extractRawToken((string) $token);
        if ($csrfRaw === null) {
            return response()->json(["error" => "csrf_invalid"], 403);
        }

        $fieldsRaw = $post["fields"] ?? "";
        $fields = json_decode((string) $fieldsRaw, true);
        if (!is_array($fields)) {
            return response()->json(["error" => "invalid_fields"], 400);
        }

        try {
            $normalized = \Integrity::normalizeFields($fields);
            $integrity = \Integrity::issueToken($normalized, $csrfRaw);
        } catch (\JsonException $e) {
            return response()->json(["error" => "canonical_failed"], 400);
        }

        \SecureFormLogger::write("verify.sign_integrity.ok", [
            "field_count" => count($normalized),
            "field_names" => array_keys($normalized),
        ]);

        return response()->json(["integrity" => $integrity]);
    }

    private function validateSetup(Request $request): JsonResponse
    {
        $signedFromClient = $request->query("signed_token")
            ? (string) $request->query("signed_token")
            : null;

        $cookieName = defined("CSRF_COOKIE_NAME") ? CSRF_COOKIE_NAME : "csrf_cookie";
        $cookieVal = (string) $request->cookie($cookieName, "");

        if (!\Csrf::validateSetup($signedFromClient, $cookieVal !== "" ? $cookieVal : null)) {
            return response()->json(["ok" => false, "error" => "csrf_setup_invalid"], 403);
        }

        return response()->json(["ok" => true]);
    }

    /**
     * @param array{name: string, value: string, expires: int, path: string, secure: bool, httponly: bool} $opts
     */
    private function withCsrfCookie(JsonResponse $response, array $opts): JsonResponse
    {
        // Symfony Cookie::create() expects a Unix timestamp, not Laravel's "minutes" offset.
        $expireAt = max(time() + 60, (int) $opts["expires"]);

        return $response->withCookie(Cookie::create(
            $opts["name"],
            $opts["value"],
            $expireAt,
            $opts["path"],
            null,
            $opts["secure"],
            $opts["httponly"],
            true,
            "lax"
        ));
    }
}
