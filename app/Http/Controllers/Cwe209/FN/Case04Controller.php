<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe209\FN;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Blade template escapes but still discloses error
// CASE: CWE-209-FN-04
final class Case04Controller extends Controller
{
    public function __invoke(Request $request)
    {
        try {
            throw new RuntimeException(NativeErrorProbe::DETAIL);
        } catch (RuntimeException $exception) {
            return response()->view('errors.diagnostic', ['exception' => $exception], 500);
        }
    }
}
