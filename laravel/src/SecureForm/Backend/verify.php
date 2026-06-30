<?php
/**
 * CSRF endpoint: issue token (Signed Double-Submit Cookie).
 * Integrity endpoint: sign form payload before submit.
 * Injection validation runs in injection.php on submit.
 */
require_once __DIR__ . "/csrf.php";
require_once __DIR__ . "/integrity.php";
require_once __DIR__ . "/logger.php";

header("Content-Type: application/json; charset=utf-8");

if ($_SERVER["REQUEST_METHOD"] === "POST" && isset($_GET["sign_integrity"])) {
    $token = $_POST["csrf_token"] ?? "";
    $cookieName = defined("CSRF_COOKIE_NAME") ? CSRF_COOKIE_NAME : "csrf_cookie";
    $cookieVal = $_COOKIE[$cookieName] ?? "";

    if (!Csrf::validate($token, $cookieVal)) {
        http_response_code(403);
        echo json_encode(["error" => "csrf_invalid"]);
        exit;
    }

    $csrfRaw = Csrf::extractRawToken($token);
    if ($csrfRaw === null) {
        http_response_code(403);
        echo json_encode(["error" => "csrf_invalid"]);
        exit;
    }

    $fieldsRaw = $_POST["fields"] ?? "";
    $fields = json_decode((string)$fieldsRaw, true);
    if (!is_array($fields)) {
        http_response_code(400);
        echo json_encode(["error" => "invalid_fields"]);
        exit;
    }

    try {
        $normalized = Integrity::normalizeFields($fields);
        $integrity = Integrity::issueToken($normalized, $csrfRaw);
    } catch (\JsonException $e) {
        http_response_code(400);
        echo json_encode(["error" => "canonical_failed"]);
        exit;
    }

    SecureFormLogger::write("verify.sign_integrity.ok", [
        "field_count" => count($normalized),
        "field_names" => array_keys($normalized),
    ]);
    echo json_encode(["integrity" => $integrity]);
    exit;
}

if (isset($_GET["validate_setup"])) {
    $signedFromClient = isset($_GET["signed_token"])
        ? (string)$_GET["signed_token"]
        : null;

    if (!Csrf::validateSetup($signedFromClient)) {
        http_response_code(403);
        echo json_encode(["ok" => false, "error" => "csrf_setup_invalid"]);
        exit;
    }

    echo json_encode(["ok" => true]);
    exit;
}

if (isset($_GET["get_token"])) {
    SecureFormLogger::write("verify.get_token.request", []);

    $token = Csrf::generateToken();
    $signed = Csrf::signToken($token);

    echo json_encode([
        "token" => $token,
        "signed_token" => $signed,
    ]);
    SecureFormLogger::write("verify.get_token.response", [
        "token" => $token,
        "signed_token" => $signed,
    ]);
    exit;
}
