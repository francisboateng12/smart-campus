<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;

$key = trim((string) ($_GET['k'] ?? ''));
if (!preg_match('/^[a-f0-9]{24,64}$/', $key)) {
    http_response_code(404);
    exit('File not found.');
}

$pdo = Database::connection();
$stmt = $pdo->prepare('SELECT mime_type, original_name, content FROM stored_files WHERE file_key = ? AND category = "avatar" LIMIT 1');
$stmt->execute([$key]);
$file = $stmt->fetch();

if (!$file) {
    http_response_code(404);
    exit('File not found.');
}

header('Content-Type: ' . $file['mime_type']);
header('Content-Length: ' . strlen((string) $file['content']));
header('Cache-Control: public, max-age=86400');
header('X-Content-Type-Options: nosniff');
echo $file['content'];
exit;
