<?php

return [
    /*
    | Master on/off switch for Session Guard.
    | false = no bind on login, no verify on web requests, listeners not registered.
    | .env: SESSION_GUARD_ENABLED=true|false  (default: true)
    */
    'enabled' => filter_var(
        env('SESSION_GUARD_ENABLED', env('FORTRESS_SESSION_GUARD', true)),
        FILTER_VALIDATE_BOOLEAN
    ),

    /*
    | HMAC secret for binding hashes. Defaults to APP_KEY.
    */
    'secret' => env('SESSION_GUARD_SECRET', env('APP_KEY', '')),

    'session_key' => 'fortress_session_binding',

    'ipv4_prefix' => (int) env('SESSION_GUARD_IPV4_PREFIX', 24),
    'ipv6_prefix' => (int) env('SESSION_GUARD_IPV6_PREFIX', 48),

    'signals' => [
        'user_agent' => true,
        'accept_language' => true,
        'ip_subnet' => true,
    ],

    /*
    | When an authenticated session has no binding (e.g. guard enabled after login),
    | force logout instead of silently binding on the next request.
    */
    'logout_if_missing_binding' => (bool) env('SESSION_GUARD_LOGOUT_IF_MISSING_BINDING', true),

    /*
    | Diagnostic logging for fingerprint bind/verify (raw signals + payload + hash).
    | .env: SESSION_GUARD_LOG_ENABLED=true|false  (default: false)
    */
    'log' => [
        'enabled' => filter_var(env('SESSION_GUARD_LOG_ENABLED', false), FILTER_VALIDATE_BOOLEAN),
        'file' => env('SESSION_GUARD_LOG_FILE', storage_path('logs/session-guard.log')),
    ],

    'redirect_route' => env('SESSION_GUARD_LOGIN_ROUTE', 'login'),

    'flash_message' => 'Sesi Anda diakhiri karena aktivitas tidak biasa. Silakan masuk kembali.',

    'json_message' => 'Session ended for security reasons.',
];
