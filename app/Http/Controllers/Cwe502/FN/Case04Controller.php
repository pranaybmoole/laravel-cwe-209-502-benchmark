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

// Native decoder converted to Closure
// CASE: CWE-502-FN-04
final class Case04Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $decoder = \Closure::fromCallable('unserialize');
        $value = $decoder($request->input('payload'));
        return response()->json(['decoded' => is_array($value)]);
    }
}
