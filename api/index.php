<?php
declare(strict_types=1);

/**
 * Vercel Serverless Front Controller for SCMS.
 * Routes requests cleanly to the corresponding PHP page while blocking internal directories.
 */

$root = dirname(__DIR__);
$uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$uriPath = '/' . ltrim($uriPath, '/');

// Block direct access to internal folders or dotfiles
if (
    preg_match('#^/(\.|config/|database/|src/|storage/|includes/|tests/|vendor/|docker/)#i', $uriPath)
    || str_contains($uriPath, '..')
) {
    http_response_code(403);
    exit('Forbidden');
}

if ($uriPath === '/' || $uriPath === '') {
    $uriPath = '/index.php';
} elseif (!str_ends_with($uriPath, '.php') && is_file($root . $uriPath . '.php')) {
    $uriPath .= '.php';
} elseif (str_ends_with($uriPath, '/') && is_file($root . $uriPath . 'index.php')) {
    $uriPath .= 'index.php';
}

$target = realpath($root . $uriPath);
$rootReal = realpath($root);

if (
    $target === false
    || $rootReal === false
    || !str_starts_with($target, $rootReal . DIRECTORY_SEPARATOR)
    || !is_file($target)
    || pathinfo($target, PATHINFO_EXTENSION) !== 'php'
    || $target === __FILE__
) {
    http_response_code(404);
    exit('Page not found.');
}

$_SERVER['SCRIPT_NAME'] = $uriPath;
$_SERVER['PHP_SELF'] = $uriPath;
chdir(dirname($target));
require $target;
