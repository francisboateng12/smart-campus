<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;

$user = Auth::requireRole('student');
$pdo = Database::connection();
$studentId = (int) ($user['student_profile_id'] ?? 0);

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    if (($_POST['action'] ?? '') === 'mark_all_read') {
        $pdo->prepare('UPDATE notifications SET is_read = 1 WHERE user_id = ?')->execute([(int) $user['id']]);
        Session::setFlash('success', 'All notifications marked as read.');
        redirect('/student/announcements.php');
    }
}

$annStmt = $pdo->prepare(
    "SELECT DISTINCT a.*, u.full_name AS author_name, c.code AS course_code
     FROM announcements a
     INNER JOIN users u ON u.id = a.author_id
     LEFT JOIN courses c ON c.id = a.course_id
     LEFT JOIN enrolments e ON e.course_id = a.course_id AND e.student_id = ? AND e.status = 'enrolled'
     WHERE (a.target_role IN ('all', 'student') AND (a.department_id IS NULL OR a.department_id = ?) AND (a.course_id IS NULL OR e.id IS NOT NULL))
     ORDER BY a.is_pinned DESC, a.id DESC"
);
$annStmt->execute([$studentId, (int) $user['department_id']]);
$announcements = $annStmt->fetchAll();

$notifStmt = $pdo->prepare('SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 40');
$notifStmt->execute([(int) $user['id']]);
$notifications = $notifStmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Announcements & Notifications';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Announcements &amp; Notifications</h1>
        <p class="text-muted small mb-4">Stay updated on university notices, course updates, and account alerts.</p>

        <div class="row g-4">
            <div class="col-lg-7">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3"><i class="bi bi-megaphone text-primary me-2"></i>Announcements</h5>
                    <div class="d-flex flex-column gap-3">
                        <?php foreach ($announcements as $a): ?>
                            <div class="border rounded p-3">
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                    <div>
                                        <?php if ($a['is_pinned']): ?><span class="badge bg-warning text-dark me-1">Pinned</span><?php endif; ?>
                                        <?php if ($a['course_code']): ?><span class="badge bg-primary me-1"><?= e($a['course_code']) ?></span><?php endif; ?>
                                        <span class="badge bg-light text-dark border"><?= e($a['priority']) ?></span>
                                    </div>
                                    <small class="text-muted"><?= e(date('M d, Y', strtotime($a['created_at']))) ?></small>
                                </div>
                                <h6 class="fw-bold mt-2 mb-1"><?= e($a['title']) ?></h6>
                                <p class="small text-muted mb-1"><?= nl2br(e($a['content'])) ?></p>
                                <small class="text-muted">From <?= e($a['author_name']) ?></small>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>

            <div class="col-lg-5">
                <div class="scms-card p-4">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <h5 class="fw-bold mb-0"><i class="bi bi-bell text-warning me-2"></i>Personal Notifications</h5>
                        <form method="POST" action="<?= e(appUrl('/student/announcements.php')) ?>" class="m-0">
                            <?= Csrf::field() ?>
                            <input type="hidden" name="action" value="mark_all_read">
                            <button type="submit" class="btn btn-outline-secondary btn-sm">Mark all read</button>
                        </form>
                    </div>
                    <?php if (empty($notifications)): ?>
                        <p class="text-muted small mb-0">No notifications yet.</p>
                    <?php else: ?>
                        <div class="list-group list-group-flush">
                            <?php foreach ($notifications as $n): ?>
                                <div class="list-group-item px-0 <?= (int)$n['is_read'] === 0 ? 'bg-primary bg-opacity-10 px-2 rounded' : '' ?>">
                                    <div class="d-flex justify-content-between">
                                        <strong class="small"><?= e($n['title']) ?></strong>
                                        <small class="text-muted"><?= e(date('M d', strtotime($n['created_at']))) ?></small>
                                    </div>
                                    <div class="small text-muted"><?= e($n['message']) ?></div>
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
