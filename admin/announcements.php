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

$admin = Auth::requireRole('admin');
$pdo = Database::connection();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? '';

    if ($action === 'create') {
        $title = Validator::cleanString($_POST['title'] ?? '', 200);
        $content = Validator::cleanString($_POST['content'] ?? '', 3000);
        $targetRole = in_array($_POST['target_role'] ?? '', ['all', 'student', 'lecturer', 'admin'], true) ? $_POST['target_role'] : 'all';
        $priority = in_array($_POST['priority'] ?? '', ['normal', 'important', 'urgent'], true) ? $_POST['priority'] : 'normal';
        $deptId = (int) ($_POST['department_id'] ?? 0);
        $isPinned = !empty($_POST['is_pinned']) ? 1 : 0;

        if ($title === '' || $content === '') {
            Session::setFlash('danger', 'Announcement title and content are required.');
        } else {
            $pdo->prepare(
                'INSERT INTO announcements (author_id, department_id, target_role, title, content, priority, is_pinned)
                 VALUES (?, ?, ?, ?, ?, ?, ?)'
            )->execute([(int) $admin['id'], $deptId > 0 ? $deptId : null, $targetRole, $title, $content, $priority, $isPinned]);

            NotificationService::notifyUsersByRole(
                $pdo,
                $targetRole,
                $title,
                mb_strimwidth($content, 0, 180, '...'),
                'announcement',
                null,
                $deptId > 0 ? $deptId : null
            );

            AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'announcement.published', 'announcement', (string) $pdo->lastInsertId(), "Published announcement '{$title}' to {$targetRole}.", 'info');
            Session::setFlash('success', 'Announcement published and notifications delivered.');
        }
        redirect('/admin/announcements.php');
    }

    if ($action === 'delete') {
        $id = (int) ($_POST['id'] ?? 0);
        $pdo->prepare('DELETE FROM announcements WHERE id = ?')->execute([$id]);
        AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'announcement.deleted', 'announcement', (string) $id, "Deleted announcement ID {$id}.", 'info');
        Session::setFlash('success', 'Announcement deleted.');
        redirect('/admin/announcements.php');
    }
}

$departments = $pdo->query('SELECT id, code, name FROM departments ORDER BY name ASC')->fetchAll();
$announcements = $pdo->query(
    'SELECT a.*, u.full_name AS author_name, d.code AS dept_code
     FROM announcements a
     INNER JOIN users u ON u.id = a.author_id
     LEFT JOIN departments d ON d.id = a.department_id
     ORDER BY a.is_pinned DESC, a.id DESC'
)->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Manage Announcements';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Campus Announcements</h1>
        <p class="text-muted small mb-4">Broadcast announcements across the university, specific roles, or departments.</p>

        <div class="row g-4">
            <div class="col-lg-4">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3"><i class="bi bi-megaphone-fill text-primary me-2"></i>Publish Announcement</h5>
                    <form method="POST" action="<?= e(appUrl('/admin/announcements.php')) ?>">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="create">
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Title</label>
                            <input type="text" class="form-control" name="title" required>
                        </div>
                        <div class="row g-2 mb-2">
                            <div class="col-6">
                                <label class="form-label small fw-semibold">Audience</label>
                                <select class="form-select" name="target_role">
                                    <option value="all">Everyone</option>
                                    <option value="student">Students Only</option>
                                    <option value="lecturer">Lecturers Only</option>
                                    <option value="admin">Admins Only</option>
                                </select>
                            </div>
                            <div class="col-6">
                                <label class="form-label small fw-semibold">Priority</label>
                                <select class="form-select" name="priority">
                                    <option value="normal">Normal</option>
                                    <option value="important">Important</option>
                                    <option value="urgent">Urgent</option>
                                </select>
                            </div>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Department Filter (Optional)</label>
                            <select class="form-select" name="department_id">
                                <option value="0">All Departments</option>
                                <?php foreach ($departments as $d): ?>
                                    <option value="<?= (int)$d['id'] ?>"><?= e($d['code'] . ' - ' . $d['name']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Message</label>
                            <textarea class="form-control" name="content" rows="4" required></textarea>
                        </div>
                        <div class="form-check mb-3">
                            <input class="form-check-input" type="checkbox" name="is_pinned" value="1" id="pinCheck">
                            <label class="form-check-label small" for="pinCheck">Pin announcement to top</label>
                        </div>
                        <button type="submit" class="btn btn-primary w-100">Publish Announcement</button>
                    </form>
                </div>
            </div>

            <div class="col-lg-8">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Published Notices (<?= count($announcements) ?>)</h5>
                    <div class="d-flex flex-column gap-3">
                        <?php foreach ($announcements as $a): ?>
                            <div class="border rounded p-3">
                                <div class="d-flex justify-content-between align-items-start gap-2">
                                    <div>
                                        <?php if ($a['is_pinned']): ?><span class="badge bg-warning text-dark me-1">Pinned</span><?php endif; ?>
                                        <span class="badge bg-primary-subtle text-primary me-1 text-uppercase"><?= e($a['target_role']) ?></span>
                                        <span class="badge bg-light text-dark border"><?= e($a['priority']) ?></span>
                                        <?php if ($a['dept_code']): ?><span class="badge bg-info-subtle text-info"><?= e($a['dept_code']) ?></span><?php endif; ?>
                                        <h6 class="fw-bold mt-2 mb-1"><?= e($a['title']) ?></h6>
                                    </div>
                                    <form method="POST" action="<?= e(appUrl('/admin/announcements.php')) ?>" class="m-0">
                                        <?= Csrf::field() ?>
                                        <input type="hidden" name="action" value="delete">
                                        <input type="hidden" name="id" value="<?= (int)$a['id'] ?>">
                                        <button type="submit" class="btn btn-outline-danger btn-sm" data-confirm="Delete this announcement?">
                                            <i class="bi bi-trash"></i>
                                        </button>
                                    </form>
                                </div>
                                <p class="small text-muted mb-2"><?= nl2br(e($a['content'])) ?></p>
                                <small class="text-muted">Posted by <?= e($a['author_name']) ?> on <?= e(date('M d, Y H:i', strtotime($a['created_at']))) ?> UTC</small>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
