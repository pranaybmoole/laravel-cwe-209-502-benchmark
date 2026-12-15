<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe209\TN;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Generic Blade error page
// CASE: CWE-209-TN-03
final class Case03Controller extends Controller
{
    public function __invoke(Request $request)
    {
        return response()->view('errors.generic', ['reference' => 'LAB-209'], 500);
    }
}
