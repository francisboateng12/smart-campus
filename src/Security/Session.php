<?php
declare(strict_types=1);

namespace SCMS\Security;

final class Session
{
    private const LAST_ACTIVITY_KEY = '_scms_last_activity';
    private const FLASH_KEY = '_scms_flash';

    public static function start(): void
    {
        if (PHP_SAPI === 'cli') {
            if (!isset($_SESSION) || !is_array($_SESSION)) {
                $_SESSION = [];
            }
            return;
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            self::enforceIdleTimeout();
            return;
        }

        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
            || (($_SERVER['SERVER_PORT'] ?? 80) == 443);

        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.cookie_httponly', '1');

        $maxIdle = envInt('SESSION_LIFETIME_SECONDS', 1800);
        if (env('VERCEL', '') !== '' || envBool('DB_SESSIONS', false)) {
            $handler = new DbSessionHandler(\SCMS\Config\Database::connection(), $maxIdle);
            session_set_save_handler($handler, true);
        }

        session_name('SCMSSESSID');
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => appBasePath() !== '' ? appBasePath() : '/',
            'domain' => '',
            'secure' => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);

        session_start();
        self::enforceIdleTimeout();
    }

    private static function enforceIdleTimeout(): void
    {
        $maxIdle = envInt('SESSION_LIFETIME_SECONDS', 1800);
        $now = time();
        if (isset($_SESSION[self::LAST_ACTIVITY_KEY]) && ($now - (int) $_SESSION[self::LAST_ACTIVITY_KEY]) > $maxIdle) {
            $hadUser = !empty($_SESSION['user_id']);
            $_SESSION = [];
            if (PHP_SAPI !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            if ($hadUser) {
                self::setFlash('warning', 'Your session expired due to inactivity. Please sign in again.');
            }
        }
        $_SESSION[self::LAST_ACTIVITY_KEY] = $now;
    }

    public static function regenerate(): void
    {
        if (PHP_SAPI !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
    }

    public static function destroy(): void
    {
        self::start();
        $_SESSION = [];
        if (PHP_SAPI !== 'cli' && session_status() === PHP_SESSION_ACTIVE) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', [
                'expires' => time() - 42000,
                'path' => $params['path'] ?? '/',
                'domain' => $params['domain'] ?? '',
                'secure' => (bool) ($params['secure'] ?? false),
                'httponly' => true,
                'samesite' => $params['samesite'] ?? 'Lax',
            ]);
            session_destroy();
        }
    }

    public static function setFlash(string $type, string $message): void
    {
        self::start();
        $_SESSION[self::FLASH_KEY][] = ['type' => $type, 'message' => $message];
    }

    public static function consumeFlashes(): array
    {
        self::start();
        $flashes = $_SESSION[self::FLASH_KEY] ?? [];
        unset($_SESSION[self::FLASH_KEY]);
        return is_array($flashes) ? $flashes : [];
    }
}
