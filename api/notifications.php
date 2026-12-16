<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;

Session::start();
$user = Auth::user();
if (!$user) {
    jsonResponse(['ok' => false, 'error' => 'Unauthorized'], 401);
}

$pdo = Database::connection();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $body = json_decode((string) file_get_contents('php://input'), true) ?: [];
    $token = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($body['_csrf_token'] ?? null);
    if (!Csrf::verify(is_string($token) ? $token : null)) {
        jsonResponse(['ok' => false, 'error' => 'Invalid CSRF token'], 403);
    }

    $action = $body['action'] ?? '';
    if ($action === 'mark_all_read') {
        $pdo->prepare('UPDATE notifications SET is_read = 1 WHERE user_id = ?')->execute([(int) $user['id']]);
        jsonResponse(['ok' => true]);
    }
    if ($action === 'mark_one_read' && !empty($body['id'])) {
        $pdo->prepare('UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?')
            ->execute([(int) $body['id'], (int) $user['id']]);
        jsonResponse(['ok' => true]);
    }
}

$stmt = $pdo->prepare('SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0');
$stmt->execute([(int) $user['id']]);
jsonResponse(['ok' => true, 'unread' => (int) $stmt->fetchColumn()]);
