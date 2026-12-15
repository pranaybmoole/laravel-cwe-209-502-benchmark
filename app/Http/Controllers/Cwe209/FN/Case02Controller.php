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

// Exception trace returned as text
// CASE: CWE-209-FN-02
final class Case02Controller extends Controller
{
    public function __invoke(Request $request)
    {
        try {
            throw new RuntimeException(NativeErrorProbe::DETAIL);
        } catch (RuntimeException $exception) {
            return response($exception->getMessage() . "\n" . $exception->getTraceAsString(), 500)
                ->header('Content-Type', 'text/plain');
        }
    }
}
