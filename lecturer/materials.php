<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;
use SCMS\Security\Validator;
use SCMS\Services\NotificationService;

$user = Auth::requireRole('lecturer');
$pdo = Database::connection();
$lecturerId = (int) ($user['lecturer_profile_id'] ?? 0);

$coursesStmt = $pdo->prepare('SELECT id, code, title FROM courses WHERE lecturer_id = ? ORDER BY code ASC');
$coursesStmt->execute([$lecturerId]);
$courses = $coursesStmt->fetchAll();
$ownedCourseIds = array_map('intval', array_column($courses, 'id'));

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? '';

    if ($action === 'upload') {
        $courseId = (int) ($_POST['course_id'] ?? 0);
        $title = Validator::cleanString($_POST['title'] ?? '', 180);
        $desc = Validator::cleanString($_POST['description'] ?? '', 800);

        if (!in_array($courseId, $ownedCourseIds, true)) {
            Session::setFlash('danger', 'You can only upload materials for your assigned courses.');
            redirect('/lecturer/materials.php');
        }
        if ($title === '') {
            Session::setFlash('danger', 'Material title is required.');
            redirect('/lecturer/materials.php');
        }

        $allowed = [
            'application/pdf' => ['pdf'],
            'text/plain' => ['txt', 'md'],
            'application/zip' => ['zip'],
            'application/x-zip-compressed' => ['zip'],
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document' => ['docx'],
            'application/vnd.openxmlformats-officedocument.presentationml.presentation' => ['pptx'],
            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' => ['xlsx'],
            'image/png' => ['png'],
            'image/jpeg' => ['jpg', 'jpeg'],
        ];
        $check = Validator::validateUpload($_FILES['material_file'] ?? [], $allowed, 10 * 1024 * 1024);
        if (!$check['ok']) {
            Session::setFlash('danger', $check['error'] ?? 'Invalid material upload.');
            redirect('/lecturer/materials.php');
        }

        $storedName = 'mat_' . $courseId . '_' . bin2hex(random_bytes(10)) . '.' . $check['ext'];
        $uploadDir = SCMS_ROOT . '/assets/uploads/materials';
        $destPath = $uploadDir . '/' . $storedName;
        $storedRef = null;

        if (is_dir($uploadDir) && is_writable($uploadDir) && @move_uploaded_file($_FILES['material_file']['tmp_name'], $destPath)) {
            $storedRef = $storedName;
        } else {
            $bin = file_get_contents($_FILES['material_file']['tmp_name']);
            if ($bin !== false) {
                $fileKey = bin2hex(random_bytes(16));
                $pdo->prepare(
                    'INSERT INTO stored_files (file_key, category, original_name, mime_type, file_size, content)
                     VALUES (?, "material", ?, ?, ?, ?)'
                )->execute([$fileKey, Validator::cleanString((string) $_FILES['material_file']['name'], 255), $check['mime'], $check['size'], $bin]);
                $storedRef = 'db:' . $fileKey;
            }
        }

        if ($storedRef !== null) {
            $pdo->prepare(
                'INSERT INTO course_materials (course_id, uploaded_by, title, description, original_filename, stored_filename, file_size, mime_type)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
            )->execute([
                $courseId,
                (int) $user['id'],
                $title,
                $desc ?: null,
                Validator::cleanString((string) $_FILES['material_file']['name'], 255),
                $storedRef,
                $check['size'],
                $check['mime'],
            ]);

            NotificationService::notifyCourseStudents(
                $pdo,
                $courseId,
                'New Course Material Uploaded',
                "New study material '{$title}' is now available for download.",
                'academic',
                '/student/materials.php'
            );
            AuditLogger::logAudit($pdo, (int) $user['id'], 'lecturer', 'material.uploaded', 'course_material', (string) $pdo->lastInsertId(), "Uploaded course material '{$title}' to course ID {$courseId}.", 'info');
            Session::setFlash('success', 'Course material uploaded and students notified.');
        } else {
            Session::setFlash('danger', 'Failed to store uploaded file.');
        }
        redirect('/lecturer/materials.php');
    }

    if ($action === 'delete') {
        $matId = (int) ($_POST['material_id'] ?? 0);
        $stmt = $pdo->prepare('SELECT cm.* FROM course_materials cm INNER JOIN courses c ON c.id = cm.course_id WHERE cm.id = ? AND c.lecturer_id = ? LIMIT 1');
        $stmt->execute([$matId, $lecturerId]);
        $mat = $stmt->fetch();
        if ($mat) {
            $stored = (string) $mat['stored_filename'];
            if (str_starts_with($stored, 'db:')) {
                $pdo->prepare('DELETE FROM stored_files WHERE file_key = ?')->execute([substr($stored, 3)]);
            } else {
                @unlink(SCMS_ROOT . '/assets/uploads/materials/' . basename($stored));
            }
            $pdo->prepare('DELETE FROM course_materials WHERE id = ?')->execute([$matId]);
            Session::setFlash('success', 'Material deleted.');
        }
        redirect('/lecturer/materials.php');
    }
}

$matStmt = $pdo->prepare(
    'SELECT cm.*, c.code AS course_code, c.title AS course_title
     FROM course_materials cm
     INNER JOIN courses c ON c.id = cm.course_id
     WHERE c.lecturer_id = ?
     ORDER BY cm.id DESC'
);
$matStmt->execute([$lecturerId]);
$materials = $matStmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Course Materials';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Upload &amp; Manage Course Materials</h1>
        <p class="text-muted small mb-4">Share lecture slides, lab sheets, and PDF notes securely with enrolled students.</p>

        <div class="row g-4">
            <div class="col-lg-4">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3"><i class="bi bi-cloud-arrow-up text-primary me-2"></i>Upload Material</h5>
                    <?php if (empty($courses)): ?>
                        <div class="alert alert-warning small mb-0">No courses assigned to you yet.</div>
                    <?php else: ?>
                        <form method="POST" action="<?= e(appUrl('/lecturer/materials.php')) ?>" enctype="multipart/form-data">
                            <?= Csrf::field() ?>
                            <input type="hidden" name="action" value="upload">
                            <div class="mb-2">
                                <label class="form-label small fw-semibold">Course</label>
                                <select class="form-select" name="course_id" required>
                                    <?php foreach ($courses as $c): ?>
                                        <option value="<?= (int)$c['id'] ?>"><?= e($c['code'] . ' - ' . $c['title']) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="mb-2">
                                <label class="form-label small fw-semibold">Material Title</label>
                                <input type="text" class="form-control" name="title" placeholder="e.g. Week 3: Consensus & Raft" required>
                            </div>
                            <div class="mb-2">
                                <label class="form-label small fw-semibold">Description</label>
                                <textarea class="form-control" name="description" rows="2"></textarea>
                            </div>
                            <div class="mb-3">
                                <label class="form-label small fw-semibold">File (PDF, DOCX, PPTX, ZIP, TXT &le; 10MB)</label>
                                <input type="file" class="form-control" name="material_file" required>
                            </div>
                            <button type="submit" class="btn btn-primary w-100">Upload &amp; Notify Students</button>
                        </form>
                    <?php endif; ?>
                </div>
            </div>

            <div class="col-lg-8">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Uploaded Materials (<?= count($materials) ?>)</h5>
                    <?php if (empty($materials)): ?>
                        <p class="text-muted small mb-0">No materials uploaded yet.</p>
                    <?php else: ?>
                        <div class="table-responsive">
                            <table class="table table-hover align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th>Course</th>
                                        <th>Title &amp; File</th>
                                        <th>Size</th>
                                        <th>Downloads</th>
                                        <th>Actions</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($materials as $m): ?>
                                        <tr>
                                            <td class="font-mono fw-semibold text-primary"><?= e($m['course_code']) ?></td>
                                            <td>
                                                <div class="fw-semibold small"><?= e($m['title']) ?></div>
                                                <div class="text-muted" style="font-size: 0.74rem;"><?= e($m['original_filename']) ?></div>
                                            </td>
                                            <td class="small"><?= round(((int)$m['file_size']) / 1024, 1) ?> KB</td>
                                            <td><span class="badge bg-light text-dark border"><?= (int)$m['download_count'] ?></span></td>
                                            <td>
                                                <div class="d-flex gap-1">
                                                    <a href="<?= e(appUrl('/download-material.php?id=' . (int)$m['id'])) ?>" class="btn btn-outline-primary btn-sm" title="Download">
                                                        <i class="bi bi-download"></i>
                                                    </a>
                                                    <form method="POST" action="<?= e(appUrl('/lecturer/materials.php')) ?>" class="m-0">
                                                        <?= Csrf::field() ?>
                                                        <input type="hidden" name="action" value="delete">
                                                        <input type="hidden" name="material_id" value="<?= (int)$m['id'] ?>">
                                                        <button type="submit" class="btn btn-outline-danger btn-sm" data-confirm="Delete this file?">
                                                            <i class="bi bi-trash"></i>
                                                        </button>
                                                    </form>
                                                </div>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
