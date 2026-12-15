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

// Request form values validated directly
// CASE: CWE-502-TN-04
final class Case04Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $theme = $request->input('theme', 'light');
        if (!in_array($theme, ['light', 'dark'], true)) {
            return response()->json(['error' => 'INVALID_THEME'], 422);
        }
        return response()->json(['theme' => $theme]);
    }
}
