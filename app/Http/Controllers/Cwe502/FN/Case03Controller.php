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

// Variable callable chosen from fixed decoder map
// CASE: CWE-502-FN-03
final class Case03Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $decoders = ['php' => 'unserialize'];
        $decoder = $decoders[$request->input('format', 'php')];
        $value = $decoder($request->input('payload'));
        return response()->json(['decoded' => is_array($value)]);
    }
}
