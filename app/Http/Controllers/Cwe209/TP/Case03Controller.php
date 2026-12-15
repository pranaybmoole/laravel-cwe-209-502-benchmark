<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe209\TP;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Boolean flag enables client errors
// CASE: CWE-209-TP-03
final class Case03Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $previous = ini_set('display_errors', true);
        try {
            return response(NativeErrorProbe::capture(), 500)
                ->header('Content-Type', 'text/plain');
        } finally {
            ini_set('display_errors', $previous);
        }
    }
}
