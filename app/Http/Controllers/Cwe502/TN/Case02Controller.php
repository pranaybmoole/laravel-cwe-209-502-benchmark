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

// JSON object instead of PHP objects
// CASE: CWE-502-TN-02
final class Case02Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $value = json_decode($request->input('payload'), false, 32, JSON_THROW_ON_ERROR);
        return response()->json(['theme' => $value->theme]);
    }
}
