<?php

use Fortress\Laravel\SecureForm\Http\Controllers\VerifyController;
use Illuminate\Support\Facades\Route;

$routeCfg = config("secure-form.route", []);
$prefix = (string) ($routeCfg["prefix"] ?? "fortress/secure-form");
$middleware = $routeCfg["middleware"] ?? ["web"];
$uri = (string) ($routeCfg["uri"] ?? "verify");
$name = (string) ($routeCfg["name"] ?? "fortress.secure-form.verify");

Route::prefix($prefix)
  ->middleware($middleware)
  ->group(function () use ($uri, $name): void {
    Route::match(["get", "post"], $uri, VerifyController::class)->name($name);
  });
