<?php
namespace App\Support;
// Harmless detector: no shell commands, network, filesystem writes or external gadgets.
final class ProbeEnvelope
{
    public static int $wakeups = 0;
    public string $label = 'LAB_OBJECT';
    public function __wakeup(): void { self::$wakeups++; }
}
