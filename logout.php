<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;

Session::start();
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $user = Auth::user();
    if ($user) {
        AuditLogger::logAudit(
            Database::connection(),
            (int) $user['id'],
            (string) $user['role'],
            'auth.logout',
            'user',
            (string) $user['id'],
            'User signed out cleanly.',
            'info'
        );
    }
    Auth::logout(true);
    Session::start();
    Session::setFlash('info', 'You have been signed out securely.');
}
redirect('/login.php');
