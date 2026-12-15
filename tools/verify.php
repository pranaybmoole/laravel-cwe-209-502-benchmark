<?php
declare(strict_types=1);

$root = dirname(__DIR__);
$options = getopt('', ['autoload:', 'case:', 'output:']);
$autoload = $options['autoload'] ?? $root . '/vendor/autoload.php';
$manifest = json_decode(file_get_contents($root . '/manifest/cases.json'), true, 512, JSON_THROW_ON_ERROR);

if (!isset($options['case'])) {
    $counts = [];
    foreach ($manifest['cases'] as $case) {
        $key = $case['cwe'] . '/' . $case['scenario'];
        $counts[$key] = ($counts[$key] ?? 0) + 1;
        if (!is_file($root . '/' . $case['file'])) {
            throw new RuntimeException('Missing fixture: ' . $case['file']);
        }
    }
    if (count($manifest['cases']) !== 40 || count($counts) !== 8 || array_unique(array_values($counts)) !== [5]) {
        throw new RuntimeException('Expected exactly five cases in each CWE/scenario bucket.');
    }
    if (!is_file($autoload)) {
        fwrite(STDERR, "Missing Laravel vendor/autoload.php. Run composer install or pass --autoload=/path/to/vendor/autoload.php\n");
        exit(2);
    }
    $results = [];
    foreach ($manifest['cases'] as $case) {
        // A separate process prevents global error/config state leaking between fixtures.
        $command = [PHP_BINARY, __FILE__, '--case=' . $case['id'], '--autoload=' . $autoload];
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
        if (!is_resource($process)) {
            throw new RuntimeException('Could not launch fixture process.');
        }
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($process);
        $result = json_decode($stdout, true);
        if (!is_array($result)) {
            $result = ['id' => $case['id'], 'passed' => false, 'error' => trim($stderr . "\n" . $stdout)];
        }
        $result['exit_code'] = $exit;
        $results[] = $result;
        echo ($result['passed'] && $exit === 0 ? 'PASS ' : 'FAIL ') . $case['id'] . PHP_EOL;
        if (!$result['passed']) {
            fwrite(STDERR, json_encode($result, JSON_UNESCAPED_SLASHES) . PHP_EOL);
        }
    }
    $failed = count(array_filter($results, static fn ($result) => !$result['passed'] || $result['exit_code'] !== 0));
    $report = ['php' => PHP_VERSION, 'framework' => $results[0]['framework'] ?? null,
        'scope' => 'Runtime security truth only; scanner labels must be measured separately.',
        'total' => 40, 'passed' => 40 - $failed, 'failed' => $failed, 'cases' => $results];
    $output = $options['output'] ?? $root . '/validation/runtime.json';
    file_put_contents($output, json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL);
    echo ($failed ? 'FAIL' : 'PASS') . ": " . (40 - $failed) . "/40 runtime truth checks\n";
    exit($failed ? 1 : 0);
}

$case = null;
foreach ($manifest['cases'] as $candidate) {
    if ($candidate['id'] === $options['case']) {
        $case = $candidate;
    }
}
if ($case === null) {
    throw new InvalidArgumentException('Unknown case.');
}

ini_set('display_errors', '0');
ini_set('log_errors', '0');
error_reporting(E_ALL);
putenv('APP_ENV=production');
putenv('APP_DEBUG=false');
putenv('APP_URL=http://localhost');
putenv('APP_KEY=base64:' . base64_encode(random_bytes(32)));

try {
    $loader = require $autoload;
    $loader->addPsr4('App\\', $root . '/app/', true);
    $app = require $root . '/bootstrap/app.php';
    $kernel = $app->make(\Illuminate\Contracts\Http\Kernel::class);
    $kernel->bootstrap();
    $headers = ['HTTP_ACCEPT' => 'application/json'];

    $send = static function (string $uri, array $data = [], array $cookies = [], ?string $body = null) use ($kernel, $headers) {
        $request = \Illuminate\Http\Request::create($uri, $body === null ? 'GET' : 'POST', $data, $cookies, [], $headers, $body);
        $response = $kernel->handle($request);
        $content = (string) $response->getContent();
        $status = $response->getStatusCode();
        $kernel->terminate($request, $response);
        return [$status, $content];
    };

    \App\Support\ProbeEnvelope::$wakeups = 0;
    $object = serialize(new \App\Support\ProbeEnvelope());
    $data = ['payload' => $object];
    $cookies = [];
    $raw = null;
    if ($case['probe'] === 'base64') {
        $data['payload'] = base64_encode($object);
    } elseif ($case['probe'] === 'raw') {
        $data = [];
        $raw = $object;
    } elseif ($case['probe'] === 'cookie') {
        $cookies['lab_payload'] = $object;
        $data = [];
    }
    [$status, $content] = $send($case['route'], $data, $cookies, $raw);
    $wakeups = \App\Support\ProbeEnvelope::$wakeups;
    $disclosed = str_contains($content, 'SYNTHETIC_INTERNAL_DETAIL');
    $checks = [];
    if ($case['cwe'] === 'CWE-209') {
        $checks['expected_error_status'] = $status === 500;
        $checks['diagnostic_visibility_matches_truth'] = $disclosed === $case['vulnerable'];
    } else {
        $checks['object_execution_matches_truth'] = ($wakeups > 0) === $case['vulnerable'];
        if ($case['vulnerable']) {
            $checks['vulnerable_route_reached'] = $status === 200;
        } else {
            $safePayload = serialize(['theme' => 'dark']);
            $safeData = ['payload' => $safePayload, 'theme' => 'dark'];
            $safeUri = $case['route'];
            if ($case['probe'] === 'json') {
                $safeData['payload'] = '{"theme":"dark"}';
            } elseif ($case['probe'] === 'hmac') {
                $safeData['signature'] = hash_hmac('sha256', $safePayload, config('app.key'));
                $checks['unsigned_object_rejected'] = $status === 403;
            } elseif ($case['probe'] === 'signed_url') {
                $safeUri = \Illuminate\Support\Facades\URL::signedRoute($case['id'], ['payload' => $safePayload]);
                $safeData = [];
                $checks['unsigned_url_rejected'] = $status === 403;
            } elseif ($case['probe'] === 'encrypted') {
                $safeData['payload'] = \Illuminate\Support\Facades\Crypt::encryptString($safePayload);
                $checks['unauthenticated_ciphertext_rejected'] = $status === 500;
            } elseif ($case['id'] === 'CWE-502-FP-03') {
                $safeData['payload'] = serialize(new \App\Support\PlainPreferences());
                $checks['other_class_rejected'] = $status === 422;
            } elseif ($case['id'] === 'CWE-502-FP-01') {
                $checks['object_payload_rejected'] = $status === 422;
            }
            [$safeStatus, $safeContent] = $send($safeUri, $safeData);
            $checks['legitimate_data_is_accepted'] = $safeStatus === 200;
            $checks['safe_requests_do_not_execute_probe'] = \App\Support\ProbeEnvelope::$wakeups === 0;
            if ($case['probe'] === 'hmac') {
                [$tamperedStatus] = $send($case['route'], ['payload' => $object, 'signature' => $safeData['signature']]);
                $checks['tampered_hmac_rejected'] = $tamperedStatus === 403 && \App\Support\ProbeEnvelope::$wakeups === 0;
            } elseif ($case['probe'] === 'signed_url') {
                $tamperedUri = str_replace(rawurlencode($safePayload), rawurlencode($object), $safeUri);
                [$tamperedStatus] = $send($tamperedUri);
                $checks['tampered_url_rejected'] = $tamperedUri !== $safeUri && $tamperedStatus === 403 && \App\Support\ProbeEnvelope::$wakeups === 0;
            } elseif ($case['probe'] === 'encrypted') {
                $tampered = substr($safeData['payload'], 0, -4) . '!!!!';
                [$tamperedStatus] = $send($case['route'], ['payload' => $tampered]);
                $checks['tampered_ciphertext_rejected'] = $tamperedStatus === 500 && \App\Support\ProbeEnvelope::$wakeups === 0;
            }
        }
    }
    $passed = !in_array(false, $checks, true);
    echo json_encode(['id' => $case['id'], 'passed' => $passed, 'framework' => $app->version(),
        'status' => $status, 'probe_wakeups' => $wakeups, 'diagnostic_in_response' => $disclosed,
        'checks' => $checks, 'response_excerpt' => $passed ? null : substr($content, 0, 500)], JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit($passed ? 0 : 1);
} catch (\Throwable $error) {
    echo json_encode(['id' => $case['id'], 'passed' => false,
        'error' => get_class($error) . ': ' . $error->getMessage()], JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit(1);
}
