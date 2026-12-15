<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe502\TN;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Request value serialized but never deserialized
// CASE: CWE-502-TN-05
final class Case05Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $encoded = serialize(['theme' => (string) $request->input('theme', 'light')]);
        return response()->json(['encoded' => base64_encode($encoded)]);
    }
}
