<?php
namespace App\Support;
final class NativeErrorProbe
{
    public const DETAIL = 'SYNTHETIC_INTERNAL_DETAIL database=lab_private path=/srv/lab/private.php token=FAKE_LAB_ONLY';
    public static function capture(): string
    {
        ob_start();
        set_error_handler(static fn (): bool => false);
        try {
            trigger_error(self::DETAIL, E_USER_WARNING);
            return (string) ob_get_contents();
        } finally {
            restore_error_handler();
            ob_end_clean();
        }
    }
}
