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

// Laravel signed URL verified before decoding
// CASE: CWE-502-FP-04
final class Case04Controller extends Controller
{
    public function __invoke(Request $request)
    {
        if (!URL::hasValidSignature($request)) {
            return response()->json(['error' => 'INVALID_SIGNATURE'], 403);
        }
        $value = unserialize($request->query('payload'));
        return response()->json(['theme' => $value['theme']]);
    }
}
