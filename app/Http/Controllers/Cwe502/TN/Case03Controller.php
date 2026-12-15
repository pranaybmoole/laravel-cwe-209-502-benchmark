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

// Source-fixed serialized literal
// CASE: CWE-502-TN-03
final class Case03Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $value = unserialize('a:1:{s:5:"theme";s:4:"dark";}');
        return response()->json(['theme' => $value['theme']]);
    }
}
