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

// HMAC authentication checked before deserialization
// CASE: CWE-502-FP-02
final class Case02Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $payload = $request->input('payload');
        $expected = hash_hmac('sha256', $payload, config('app.key'));
        if (!hash_equals($expected, (string) $request->input('signature'))) {
            return response()->json(['error' => 'INVALID_SIGNATURE'], 403);
        }
        $value = unserialize($payload);
        return response()->json(['theme' => $value['theme']]);
    }
}
