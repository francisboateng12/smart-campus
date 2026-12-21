<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Session;

Session::start();
$user = Auth::requireLogin();
$materialId = (int) ($_GET['id'] ?? 0);

if ($materialId <= 0) {
    http_response_code(400);
    exit('Invalid material ID.');
}

$pdo = Database::connection();
$stmt = $pdo->prepare(
    'SELECT cm.*, c.lecturer_id
     FROM course_materials cm
     INNER JOIN courses c ON c.id = cm.course_id
     WHERE cm.id = ? LIMIT 1'
);
$stmt->execute([$materialId]);
$material = $stmt->fetch();

if (!$material) {
    http_response_code(404);
    exit('Material not found.');
}

// Strict RBAC authorization check
$authorized = false;
if ($user['role'] === 'admin') {
    $authorized = true;
} elseif ($user['role'] === 'lecturer' && (int) $material['lecturer_id'] === (int) ($user['lecturer_profile_id'] ?? 0)) {
    $authorized = true;
} elseif ($user['role'] === 'student') {
    $enrStmt = $pdo->prepare(
        "SELECT id FROM enrolments WHERE student_id = ? AND course_id = ? AND status = 'enrolled' LIMIT 1"
    );
    $enrStmt->execute([(int) ($user['student_profile_id'] ?? 0), (int) $material['course_id']]);
    if ($enrStmt->fetchColumn()) {
        $authorized = true;
    }
}

if (!$authorized) {
    AuditLogger::logAudit(
        $pdo,
        (int) $user['id'],
        (string) $user['role'],
        'material.unauthorized_download',
        'course_material',
        (string) $materialId,
        'Denied unauthorized download attempt.',
        'warning'
    );
    http_response_code(403);
    exit('You are not authorized to download this course material.');
}

$rawStored = (string) $material['stored_filename'];
if (str_starts_with($rawStored, 'db:')) {
    $fileKey = substr($rawStored, 3);
    $fStmt = $pdo->prepare('SELECT content, file_size FROM stored_files WHERE file_key = ? AND category = "material" LIMIT 1');
    $fStmt->execute([$fileKey]);
    $dbFile = $fStmt->fetch();
    if (!$dbFile) {
        http_response_code(404);
        exit('Material file missing in database.');
    }
    $pdo->prepare('UPDATE course_materials SET download_count = download_count + 1 WHERE id = ?')->execute([$materialId]);
    header('Content-Description: File Transfer');
    header('Content-Type: ' . $material['mime_type']);
    header('Content-Disposition: attachment; filename="' . str_replace('"', '', basename((string) $material['original_filename'])) . '"');
    header('Content-Length: ' . (int) $dbFile['file_size']);
    header('X-Content-Type-Options: nosniff');
    echo $dbFile['content'];
    exit;
}

$safeBasename = basename($rawStored);
$filePath = SCMS_ROOT . '/assets/uploads/materials/' . $safeBasename;
if (!is_file($filePath)) {
    http_response_code(404);
    exit('Material file missing on server.');
}

$pdo->prepare('UPDATE course_materials SET download_count = download_count + 1 WHERE id = ?')->execute([$materialId]);

header('Content-Description: File Transfer');
header('Content-Type: ' . $material['mime_type']);
header('Content-Disposition: attachment; filename="' . str_replace('"', '', basename((string) $material['original_filename'])) . '"');
header('Content-Length: ' . filesize($filePath));
header('X-Content-Type-Options: nosniff');
readfile($filePath);
exit;
