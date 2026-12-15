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

// Native error display explicitly disabled
// CASE: CWE-209-TN-04
final class Case04Controller extends Controller
{
    public function __invoke(Request $request)
    {
        $previous = ini_set('display_errors', '0');
        try {
            NativeErrorProbe::capture();
            return response('Request failed. Reference: LAB-209', 500);
        } finally {
            ini_set('display_errors', $previous);
        }
    }
}
