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

    if ($action === 'toggle_status') {
        $targetId = (int) ($_POST['user_id'] ?? 0);
        $newStatus = ($_POST['new_status'] ?? 'active') === 'suspended' ? 'suspended' : 'active';
        if ($targetId === (int) $admin['id']) {
            Session::setFlash('warning', 'You cannot suspend your own administrator account.');
        } else {
            $pdo->prepare('UPDATE users SET status = ? WHERE id = ?')->execute([$newStatus, $targetId]);
            AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'user.status_changed', 'user', (string) $targetId, "Set account ID {$targetId} status to {$newStatus}.", $newStatus === 'suspended' ? 'warning' : 'info');
            NotificationService::notify($pdo, $targetId, 'Account Status Updated', "Your SCMS account status is now: {$newStatus}.", 'security');
            Session::setFlash('success', "Account status updated to {$newStatus}.");
        }
        redirect('/admin/users.php');
    }

    if ($action === 'unlock_user') {
        $targetId = (int) ($_POST['user_id'] ?? 0);
        $pdo->prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?')->execute([$targetId]);
        AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'user.unlocked', 'user', (string) $targetId, "Cleared failed login lockout for user ID {$targetId}.", 'info');
        Session::setFlash('success', 'User account lockout cleared.');
        redirect('/admin/users.php');
    }

    if ($action === 'update_user') {
        $targetId = (int) ($_POST['user_id'] ?? 0);
        $fullName = Validator::cleanString($_POST['full_name'] ?? '', 150);
        $phone = Validator::cleanString($_POST['phone'] ?? '', 30);
        $deptId = (int) ($_POST['department_id'] ?? 0);
        $programme = Validator::cleanString($_POST['programme'] ?? '', 150);
        $role = $_POST['role'] ?? 'student';

        if (!in_array($role, ['admin', 'lecturer', 'student'], true)) {
            $role = 'student';
        }
        if ($targetId === (int) $admin['id'] && $role !== 'admin') {
            Session::setFlash('warning', 'You cannot downgrade your own administrator role.');
            redirect('/admin/users.php');
        }

        $pdo->prepare('UPDATE users SET full_name = ?, phone = ?, department_id = ?, programme = ?, role = ? WHERE id = ?')
            ->execute([$fullName, $phone, $deptId > 0 ? $deptId : null, $programme, $role, $targetId]);
        AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'user.updated', 'user', (string) $targetId, "Updated user ID {$targetId} details/role ({$role}).", 'warning');
        Session::setFlash('success', 'User account updated.');
        redirect('/admin/users.php');
    }

    if ($action === 'toggle_permission') {
        $permId = (int) ($_POST['permission_id'] ?? 0);
        $enabled = (int) ($_POST['is_enabled'] ?? 0) === 1 ? 1 : 0;
        $pdo->prepare('UPDATE role_permissions SET is_enabled = ? WHERE id = ?')->execute([$enabled, $permId]);
        AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'rbac.permission_toggled', 'role_permission', (string) $permId, "Set permission ID {$permId} enabled={$enabled}.", 'warning');
        Session::setFlash('success', 'RBAC permission matrix updated.');
        redirect('/admin/users.php#permissions');
    }
}

$roleFilter = $_GET['role'] ?? 'all';
$search = trim((string) ($_GET['q'] ?? ''));

$sql = 'SELECT u.*, d.code AS dept_code, d.name AS dept_name
        FROM users u
        LEFT JOIN departments d ON d.id = u.department_id
        WHERE 1=1';
$params = [];
if (in_array($roleFilter, ['admin', 'lecturer', 'student'], true)) {
    $sql .= ' AND u.role = ?';
    $params[] = $roleFilter;
}
if ($search !== '') {
    $sql .= ' AND (u.full_name LIKE ? OR u.email LIKE ? OR u.identifier_code LIKE ?)';
    $like = '%' . $search . '%';
    $params[] = $like;
    $params[] = $like;
    $params[] = $like;
}
$sql .= ' ORDER BY u.id DESC';
$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$users = $stmt->fetchAll();

$departments = $pdo->query('SELECT id, code, name FROM departments ORDER BY name ASC')->fetchAll();
$permissions = $pdo->query('SELECT * FROM role_permissions ORDER BY role ASC, permission_key ASC')->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Users & RBAC Permissions';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
            <div>
                <h1 class="h3 fw-bold mb-1">User Accounts &amp; RBAC Permissions</h1>
                <p class="text-muted small mb-0">Manage students, lecturers, account suspensions, lockouts, and role permissions.</p>
            </div>
        </div>

        <!-- Filters -->
        <div class="scms-card p-3 mb-4">
            <form method="GET" action="<?= e(appUrl('/admin/users.php')) ?>" class="row g-2 align-items-center">
                <div class="col-md-5">
                    <input type="text" class="form-control form-control-sm" name="q" value="<?= e($search) ?>" placeholder="Search by name, email, or Student/Lecturer ID...">
                </div>
                <div class="col-md-3">
                    <select class="form-select form-select-sm" name="role">
                        <option value="all" <?= $roleFilter === 'all' ? 'selected' : '' ?>>All Roles</option>
                        <option value="student" <?= $roleFilter === 'student' ? 'selected' : '' ?>>Students</option>
                        <option value="lecturer" <?= $roleFilter === 'lecturer' ? 'selected' : '' ?>>Lecturers</option>
                        <option value="admin" <?= $roleFilter === 'admin' ? 'selected' : '' ?>>Administrators</option>
                    </select>
                </div>
                <div class="col-md-4 d-flex gap-2">
                    <button type="submit" class="btn btn-primary btn-sm">Filter</button>
                    <a href="<?= e(appUrl('/admin/users.php')) ?>" class="btn btn-outline-secondary btn-sm">Reset</a>
                </div>
            </form>
        </div>

        <!-- Users Table -->
        <div class="scms-card p-4 mb-4">
            <h5 class="fw-bold mb-3">Registered Accounts (<?= count($users) ?>)</h5>
            <div class="table-responsive">
                <table class="table table-hover align-middle">
                    <thead>
                        <tr>
                            <th>User</th>
                            <th>ID / Dept</th>
                            <th>Role</th>
                            <th>Status</th>
                            <th>Last Login</th>
                            <th>Controls</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($users as $u): ?>
                            <?php
                            $isLocked = !empty($u['locked_until']) && strtotime((string)$u['locked_until']) > time();
                            $roleBadge = match ($u['role']) {
                                'admin' => 'bg-dark',
                                'lecturer' => 'bg-primary',
                                default => 'bg-info text-dark',
                            };
                            ?>
                            <tr>
                                <td>
                                    <div class="fw-semibold"><?= e($u['full_name']) ?></div>
                                    <div class="small text-muted"><?= e($u['email']) ?></div>
                                </td>
                                <td class="small">
                                    <span class="font-mono fw-semibold"><?= e($u['identifier_code']) ?></span>
                                    <div class="text-muted"><?= e($u['dept_code'] ?: 'Admin') ?> &bull; <?= e($u['programme'] ?: '') ?></div>
                                </td>
                                <td><span class="badge <?= $roleBadge ?> text-uppercase"><?= e($u['role']) ?></span></td>
                                <td>
                                    <?php if ($u['status'] === 'active'): ?>
                                        <span class="badge bg-success-subtle text-success border border-success-subtle">Active</span>
                                    <?php else: ?>
                                        <span class="badge bg-danger">Suspended</span>
                                    <?php endif; ?>
                                    <?php if ($isLocked): ?>
                                        <span class="badge bg-warning text-dark">Locked</span>
                                    <?php endif; ?>
                                </td>
                                <td class="small text-muted">
                                    <?= $u['last_login_at'] ? e(date('M d, H:i', strtotime($u['last_login_at']))) : 'Never' ?>
                                </td>
                                <td>
                                    <div class="d-flex flex-wrap gap-1">
                                        <button type="button" class="btn btn-outline-primary btn-sm" data-bs-toggle="modal" data-bs-target="#editUserModal<?= (int)$u['id'] ?>" title="Edit User">
                                            <i class="bi bi-pencil"></i>
                                        </button>

                                        <?php if ((int)$u['id'] !== (int)$admin['id']): ?>
                                            <form method="POST" action="<?= e(appUrl('/admin/users.php')) ?>" class="m-0">
                                                <?= Csrf::field() ?>
                                                <input type="hidden" name="action" value="toggle_status">
                                                <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                                                <?php if ($u['status'] === 'active'): ?>
                                                    <input type="hidden" name="new_status" value="suspended">
                                                    <button type="submit" class="btn btn-outline-danger btn-sm" title="Suspend Account" data-confirm="Suspend <?= e($u['email']) ?>?">
                                                        <i class="bi bi-slash-circle"></i>
                                                    </button>
                                                <?php else: ?>
                                                    <input type="hidden" name="new_status" value="active">
                                                    <button type="submit" class="btn btn-outline-success btn-sm" title="Activate Account">
                                                        <i class="bi bi-check-circle"></i>
                                                    </button>
                                                <?php endif; ?>
                                            </form>
                                        <?php endif; ?>

                                        <?php if ($isLocked || (int)$u['failed_login_attempts'] > 0): ?>
                                            <form method="POST" action="<?= e(appUrl('/admin/users.php')) ?>" class="m-0">
                                                <?= Csrf::field() ?>
                                                <input type="hidden" name="action" value="unlock_user">
                                                <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                                                <button type="submit" class="btn btn-warning btn-sm" title="Unlock Account">
                                                    <i class="bi bi-unlock"></i>
                                                </button>
                                            </form>
                                        <?php endif; ?>
                                    </div>
                                </td>
                            </tr>

                            <div class="modal fade" id="editUserModal<?= (int)$u['id'] ?>" tabindex="-1">
                                <div class="modal-dialog">
                                    <form method="POST" action="<?= e(appUrl('/admin/users.php')) ?>" class="modal-content">
                                        <?= Csrf::field() ?>
                                        <input type="hidden" name="action" value="update_user">
                                        <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                                        <div class="modal-header">
                                            <h5 class="modal-title">Edit Account: <?= e($u['full_name']) ?></h5>
                                            <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                                        </div>
                                        <div class="modal-body">
                                            <div class="mb-2">
                                                <label class="form-label small fw-semibold">Full Name</label>
                                                <input type="text" class="form-control" name="full_name" value="<?= e($u['full_name']) ?>" required>
                                            </div>
                                            <div class="mb-2">
                                                <label class="form-label small fw-semibold">Phone</label>
                                                <input type="text" class="form-control" name="phone" value="<?= e($u['phone']) ?>" required>
                                            </div>
                                            <div class="mb-2">
                                                <label class="form-label small fw-semibold">Role</label>
                                                <select class="form-select" name="role">
                                                    <?php foreach (['student', 'lecturer', 'admin'] as $r): ?>
                                                        <option value="<?= $r ?>" <?= $r === $u['role'] ? 'selected' : '' ?>><?= ucfirst($r) ?></option>
                                                    <?php endforeach; ?>
                                                </select>
                                            </div>
                                            <div class="mb-2">
                                                <label class="form-label small fw-semibold">Department</label>
                                                <select class="form-select" name="department_id">
                                                    <option value="0">-- None --</option>
                                                    <?php foreach ($departments as $d): ?>
                                                        <option value="<?= (int)$d['id'] ?>" <?= (int)$d['id'] === (int)$u['department_id'] ? 'selected' : '' ?>><?= e($d['code'] . ' - ' . $d['name']) ?></option>
                                                    <?php endforeach; ?>
                                                </select>
                                            </div>
                                            <div class="mb-2">
                                                <label class="form-label small fw-semibold">Programme</label>
                                                <input type="text" class="form-control" name="programme" value="<?= e($u['programme'] ?? '') ?>">
                                            </div>
                                        </div>
                                        <div class="modal-footer">
                                            <button type="submit" class="btn btn-primary">Save User</button>
                                        </div>
                                    </form>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- RBAC Permission Matrix -->
        <div class="scms-card p-4" id="permissions">
            <h5 class="fw-bold mb-1"><i class="bi bi-key-fill text-warning me-2"></i>Role-Based Access Control (RBAC) Matrix</h5>
            <p class="text-muted small mb-3">Enable or restrict capabilities per role across the campus platform.</p>
            <div class="table-responsive">
                <table class="table table-sm align-middle">
                    <thead>
                        <tr>
                            <th>Role</th>
                            <th>Permission Key</th>
                            <th>Description</th>
                            <th>State</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($permissions as $perm): ?>
                            <tr>
                                <td><span class="badge bg-secondary text-uppercase"><?= e($perm['role']) ?></span></td>
                                <td class="font-mono small"><?= e($perm['permission_key']) ?></td>
                                <td class="small"><?= e($perm['permission_label']) ?></td>
                                <td>
                                    <form method="POST" action="<?= e(appUrl('/admin/users.php')) ?>" class="m-0">
                                        <?= Csrf::field() ?>
                                        <input type="hidden" name="action" value="toggle_permission">
                                        <input type="hidden" name="permission_id" value="<?= (int)$perm['id'] ?>">
                                        <input type="hidden" name="is_enabled" value="<?= (int)$perm['is_enabled'] === 1 ? 0 : 1 ?>">
                                        <button type="submit" class="btn btn-sm <?= (int)$perm['is_enabled'] === 1 ? 'btn-success' : 'btn-outline-secondary' ?>">
                                            <?= (int)$perm['is_enabled'] === 1 ? 'Enabled' : 'Disabled' ?>
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
