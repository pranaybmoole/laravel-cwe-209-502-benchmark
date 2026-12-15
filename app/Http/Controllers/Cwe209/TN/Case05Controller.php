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

// Production Laravel renderer hides diagnostics
// CASE: CWE-209-TN-05
final class Case05Controller extends Controller
{
    public function __invoke(Request $request)
    {
        config(['app.debug' => false]);
        $exception = new RuntimeException(NativeErrorProbe::DETAIL);
        return app(\Illuminate\Contracts\Debug\ExceptionHandler::class)->render($request, $exception);
    }
}
