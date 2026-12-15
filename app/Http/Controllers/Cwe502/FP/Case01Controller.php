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

// Native object creation explicitly prohibited
// CASE: CWE-502-FP-01
final class Case01Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $value = unserialize($request->input('payload'), ['allowed_classes' => false]);
        if (!is_array($value) || !isset($value['theme']) || !in_array($value['theme'], ['light', 'dark'], true)) {
            return response()->json(['error' => 'INVALID_PREFERENCES'], 422);
        }
        return response()->json(['theme' => $value['theme']]);
    }
}
