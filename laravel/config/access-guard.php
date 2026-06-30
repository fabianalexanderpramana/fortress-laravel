<?php

return [
  /*
    | HMAC secret for IdentityToken (Bearer). Use a long random string in production.
    */
  "secret" => env("ACCESS_GUARD_SECRET", ""),

  "token_ttl_seconds" => (int) env("ACCESS_GUARD_TOKEN_TTL", 3600),

  /**
   * role => [permission, ...]
   */
  "role_permissions" => [
    "ADMIN" => ["users:manage", "pelayans:dropdown", "profile:view"],
    "PELAYAN" => ["profile:view"],
  ],

  /**
   * Resolve AccessGuard\Subject from the request.
   * Default: Bearer token, session key fortress_subject, then Auth::user().
   */
  "subject_resolver" => \Fortress\Laravel\AccessGuard\Resolvers\DefaultSubjectResolver::class,

  /**
   * Optional: map Authenticatable to Subject.
   * function (object $user): \AccessGuard\Subject
   */
  "user_subject_mapper" => null,
];
