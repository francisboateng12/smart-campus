<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;

$user = Auth::requireRole('student');
$pdo = Database::connection();
$studentId = (int) ($user['student_profile_id'] ?? 0);

$stmt = $pdo->prepare(
    "SELECT cm.*, c.code AS course_code, c.title AS course_title, u.full_name AS uploader_name
     FROM course_materials cm
     INNER JOIN courses c ON c.id = cm.course_id
     INNER JOIN enrolments e ON e.course_id = c.id AND e.student_id = ? AND e.status = 'enrolled'
     INNER JOIN users u ON u.id = cm.uploaded_by
     ORDER BY cm.id DESC"
);
$stmt->execute([$studentId]);
$materials = $stmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Course Materials';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Download Course Materials</h1>
        <p class="text-muted small mb-4">Lecture notes, lab manuals, and study resources for your enrolled courses.</p>

        <div class="scms-card p-4">
            <?php if (empty($materials)): ?>
                <div class="alert alert-info small mb-0">No course materials have been uploaded for your registered courses yet.</div>
            <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Course</th>
                                <th>Resource</th>
                                <th>Lecturer</th>
                                <th>Size</th>
                                <th>Uploaded</th>
                                <th>Download</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($materials as $m): ?>
                                <tr>
                                    <td class="font-mono fw-bold text-primary"><?= e($m['course_code']) ?></td>
                                    <td>
                                        <div class="fw-semibold"><?= e($m['title']) ?></div>
                                        <div class="small text-muted"><?= e($m['original_filename']) ?></div>
                                    </td>
                                    <td class="small"><?= e($m['uploader_name']) ?></td>
                                    <td class="small"><?= round(((int)$m['file_size']) / 1024, 1) ?> KB</td>
                                    <td class="small text-muted"><?= e(date('M d, Y', strtotime($m['created_at']))) ?></td>
                                    <td>
                                        <a href="<?= e(appUrl('/download-material.php?id=' . (int)$m['id'])) ?>" class="btn btn-primary btn-sm">
                                            <i class="bi bi-download me-1"></i> Download
                                        </a>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
