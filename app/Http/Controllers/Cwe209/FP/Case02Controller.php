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

// Testing-only diagnostic setting
// CASE: CWE-209-FP-02
final class Case02Controller extends Controller
{
    public function __invoke(Request $request)
    {
        if (app()->environment('testing')) {
            ini_set('display_errors', '1');
        }
        return response('Request failed. Reference: LAB-209', 500);
    }
}
