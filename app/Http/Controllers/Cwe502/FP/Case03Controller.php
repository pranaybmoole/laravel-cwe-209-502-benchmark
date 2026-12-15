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

// Only a data-only preference class is allowed
// CASE: CWE-502-FP-03
final class Case03Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $value = unserialize($request->input('payload'), ['allowed_classes' => [PlainPreferences::class]]);
        if (!$value instanceof PlainPreferences || !in_array($value->theme, ['light', 'dark'], true)) {
            return response()->json(['error' => 'INVALID_PREFERENCES'], 422);
        }
        return response()->json(['theme' => $value->theme]);
    }
}
