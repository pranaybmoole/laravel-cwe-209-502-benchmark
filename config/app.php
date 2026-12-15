<?php
return [
    'name' => 'Laravel CWE lab',
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
    'url' => env('APP_URL', 'http://localhost'),
    'key' => env('APP_KEY'),
    'cipher' => 'AES-256-CBC',
    'timezone' => 'UTC', 'locale' => 'en', 'fallback_locale' => 'en',
];
