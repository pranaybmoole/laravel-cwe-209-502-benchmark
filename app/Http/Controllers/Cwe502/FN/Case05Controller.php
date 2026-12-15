<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe502\FN;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Indirect callable with argument array
// CASE: CWE-502-FN-05
final class Case05Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $decoder = implode('', ['un', 'serialize']);
        $value = call_user_func_array($decoder, [$request->input('payload')]);
        return response()->json(['decoded' => is_array($value)]);
    }
}
