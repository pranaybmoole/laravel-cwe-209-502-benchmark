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

// Unencrypted custom cookie decoded directly
// CASE: CWE-502-TP-05
final class Case05Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $payload = $request->cookie('lab_payload');
        $value = unserialize($payload);
        return response()->json(['decoded' => is_array($value)]);
    }
}
