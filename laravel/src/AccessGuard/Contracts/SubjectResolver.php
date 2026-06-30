<?php

declare(strict_types=1);

namespace Fortress\Laravel\AccessGuard\Contracts;

use AccessGuard\Subject;
use Illuminate\Http\Request;

interface SubjectResolver
{
    public function resolve(Request $request): ?Subject;
}
