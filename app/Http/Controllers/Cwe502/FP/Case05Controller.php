<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe502\FP;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Authenticated Laravel ciphertext is verified before deserialization
// CASE: CWE-502-FP-05
final class Case05Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $payload = \Illuminate\Support\Facades\Crypt::decryptString($request->input('payload'));
        $value = unserialize($payload);
        return response()->json(['theme' => $value['theme']]);
    }
}
