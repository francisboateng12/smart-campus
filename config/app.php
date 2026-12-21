<?php
declare(strict_types=1);

define('SCMS_ROOT', dirname(__DIR__));

require_once SCMS_ROOT . '/vendor/autoload.php';
require_once SCMS_ROOT . '/config/env.php';
require_once SCMS_ROOT . '/config/database.php';

loadEnvFile(SCMS_ROOT . '/.env');

date_default_timezone_set(env('APP_TIMEZONE', 'UTC'));

if (PHP_SAPI !== 'cli' && strtolower(env('APP_ENV', 'production')) === 'production') {
    ini_set('display_errors', '0');
    ini_set('log_errors', '1');
}

/**
 * Dynamically detects the base URL path for the application so links work
 * seamlessly whether served at http://localhost/smart-campus, http://localhost:8000,
 * or http://stockmaster.test/smart-campus.
 */
function appBasePath(): string
{
    static $basePath = null;
    if ($basePath !== null) {
        return $basePath;
    }

    if (PHP_SAPI === 'cli') {
        $parsed = parse_url(env('APP_URL', 'http://localhost/smart-campus'), PHP_URL_PATH);
        $basePath = rtrim((string) ($parsed ?: ''), '/');
        return $basePath;
    }

    if (env('VERCEL', '') !== '') {
        $basePath = '';
        return $basePath;
    }

    $docRoot = str_replace('\\', '/', realpath($_SERVER['DOCUMENT_ROOT'] ?? '') ?: '');
    $appRoot = str_replace('\\', '/', realpath(SCMS_ROOT) ?: SCMS_ROOT);

    if ($docRoot !== '' && str_starts_with(strtolower($appRoot), strtolower($docRoot))) {
        $rel = substr($appRoot, strlen($docRoot));
        $basePath = rtrim('/' . ltrim($rel, '/'), '/');
        return $basePath;
    }

    $scriptName = str_replace('\\', '/', $_SERVER['SCRIPT_NAME'] ?? '');
    $dir = dirname($scriptName);
    foreach (['/admin', '/lecturer', '/student', '/api'] as $sub) {
        if (str_ends_with($dir, $sub)) {
            $dir = substr($dir, 0, -strlen($sub));
            break;
        }
    }
    $basePath = rtrim($dir, '/');
    if ($basePath === '.') {
        $basePath = '';
    }
    return $basePath;
}

function appUrl(string $path = ''): string
{
    $base = appBasePath();
    $clean = '/' . ltrim($path, '/');
    if ($path === '' || $path === '/') {
        return ($base === '' ? '/' : $base . '/');
    }
    return $base . $clean;
}

function fullAppOrigin(): string
{
    if (PHP_SAPI === 'cli') {
        $parts = parse_url(env('APP_URL', 'http://localhost'));
        $scheme = $parts['scheme'] ?? 'http';
        $host = $parts['host'] ?? 'localhost';
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        return $scheme . '://' . $host . $port;
    }
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
        || (($_SERVER['SERVER_PORT'] ?? 80) == 443);
    $scheme = $isHttps ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    return $scheme . '://' . $host;
}

function e(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function clientIp(): string
{
    return $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
}

function userAgent(): string
{
    return substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? 'CLI/Unknown'), 0, 255);
}

function redirect(string $path): never
{
    header('Location: ' . appUrl($path));
    exit;
}

function jsonResponse(array $payload, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function sendSecurityHeaders(): void
{
    if (headers_sent() || PHP_SAPI === 'cli') {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=(), publickey-credentials-get=(self), publickey-credentials-create=(self)');
    if ((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
}
