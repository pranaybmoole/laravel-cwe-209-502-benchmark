<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe209\TN;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Exception logged only on the server
// CASE: CWE-209-TN-01
final class Case01Controller extends Controller
{
    public function __invoke(Request $request)
    {
        Log::error(NativeErrorProbe::DETAIL);
        return response('Request failed. Reference: LAB-209', 500);
    }
}
