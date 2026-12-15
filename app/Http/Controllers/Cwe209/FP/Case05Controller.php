<?php

declare(strict_types=1);

namespace App\Http\Controllers\Cwe209\FP;

use App\Http\Controllers\Controller;
use App\Support\NativeErrorProbe;
use App\Support\PlainPreferences;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\URL;
use ReflectionFunction;
use RuntimeException;

// Native errors are directed to server stderr
// CASE: CWE-209-FP-05
final class Case05Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $previous = ini_set('display_errors', 'stderr');
        try {
            NativeErrorProbe::capture();
            return response('Request failed. Reference: LAB-209', 500);
        } finally {
            ini_set('display_errors', $previous);
        }
    }
}
