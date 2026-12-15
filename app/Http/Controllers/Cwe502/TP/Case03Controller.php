<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe502\TP;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Base64 input is still untrusted
// CASE: CWE-502-TP-03
final class Case03Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $payload = base64_decode($request->input('payload'), true);
        $value = unserialize($payload);
        return response()->json(['decoded' => is_array($value)]);
    }
}
