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
$ownedIds = array_map('intval', array_column($courses, 'id'));

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? '';
    if ($action === 'create') {
        $courseId = (int) ($_POST['course_id'] ?? 0);
        $title = Validator::cleanString($_POST['title'] ?? '', 200);
        $content = Validator::cleanString($_POST['content'] ?? '', 3000);
        $priority = in_array($_POST['priority'] ?? '', ['normal', 'important', 'urgent'], true) ? $_POST['priority'] : 'normal';

        if ($title === '' || $content === '') {
            Session::setFlash('danger', 'Title and message are required.');
        } elseif ($courseId > 0 && !in_array($courseId, $ownedIds, true)) {
            Session::setFlash('danger', 'You can only send course announcements for your assigned courses.');
        } else {
            $pdo->prepare(
                "INSERT INTO announcements (author_id, department_id, course_id, target_role, title, content, priority)
                 VALUES (?, ?, ?, 'student', ?, ?, ?)"
            )->execute([
                (int) $user['id'],
                (int) $user['department_id'],
                $courseId > 0 ? $courseId : null,
                $title,
                $content,
                $priority,
            ]);

            if ($courseId > 0) {
                NotificationService::notifyCourseStudents($pdo, $courseId, $title, mb_strimwidth($content, 0, 180, '...'), 'announcement', '/student/announcements.php');
            } else {
                NotificationService::notifyUsersByRole($pdo, 'student', $title, mb_strimwidth($content, 0, 180, '...'), 'announcement', '/student/announcements.php', (int) $user['department_id']);
            }

            AuditLogger::logAudit($pdo, (int) $user['id'], 'lecturer', 'announcement.sent', 'announcement', (string) $pdo->lastInsertId(), "Lecturer published '{$title}'.", 'info');
            Session::setFlash('success', 'Announcement sent to students.');
        }
        redirect('/lecturer/announcements.php');
    }
}

$annStmt = $pdo->prepare(
    'SELECT a.*, c.code AS course_code
     FROM announcements a
     LEFT JOIN courses c ON c.id = a.course_id
     WHERE a.author_id = ?
     ORDER BY a.id DESC'
);
$annStmt->execute([(int) $user['id']]);
$myAnnouncements = $annStmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Send Announcements';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Send Student Announcements</h1>
        <p class="text-muted small mb-4">Notify students in a specific course or across your department.</p>

        <div class="row g-4">
            <div class="col-lg-5">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3"><i class="bi bi-send text-primary me-2"></i>Compose Announcement</h5>
                    <form method="POST" action="<?= e(appUrl('/lecturer/announcements.php')) ?>">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="create">
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Target Course</label>
                            <select class="form-select" name="course_id">
                                <option value="0">All Students in My Department</option>
                                <?php foreach ($courses as $c): ?>
                                    <option value="<?= (int)$c['id'] ?>"><?= e($c['code'] . ' - ' . $c['title']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Priority</label>
                            <select class="form-select" name="priority">
                                <option value="normal">Normal</option>
                                <option value="important">Important</option>
                                <option value="urgent">Urgent</option>
                            </select>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Title</label>
                            <input type="text" class="form-control" name="title" required>
                        </div>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold">Message</label>
                            <textarea class="form-control" name="content" rows="4" required></textarea>
                        </div>
                        <button type="submit" class="btn btn-primary w-100">Send Announcement</button>
                    </form>
                </div>
            </div>

            <div class="col-lg-7">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">My Sent Announcements (<?= count($myAnnouncements) ?>)</h5>
                    <?php if (empty($myAnnouncements)): ?>
                        <p class="text-muted small mb-0">You have not posted any announcements yet.</p>
                    <?php else: ?>
                        <div class="d-flex flex-column gap-3">
                            <?php foreach ($myAnnouncements as $a): ?>
                                <div class="border rounded p-3">
                                    <div class="d-flex justify-content-between align-items-center mb-1">
                                        <span class="badge bg-primary-subtle text-primary"><?= e($a['course_code'] ?: 'Department Students') ?></span>
                                        <small class="text-muted"><?= e(date('M d, Y H:i', strtotime($a['created_at']))) ?></small>
                                    </div>
                                    <h6 class="fw-bold mb-1"><?= e($a['title']) ?></h6>
                                    <p class="small text-muted mb-0"><?= nl2br(e($a['content'])) ?></p>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
