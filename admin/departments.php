<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;
use SCMS\Security\Validator;

$admin = Auth::requireRole('admin');
$pdo = Database::connection();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? '';

    if ($action === 'create' || $action === 'update') {
        $id = (int) ($_POST['id'] ?? 0);
        $code = strtoupper(Validator::cleanString($_POST['code'] ?? '', 20));
        $name = Validator::cleanString($_POST['name'] ?? '', 150);
        $faculty = Validator::cleanString($_POST['faculty'] ?? '', 150);
        $hod = Validator::cleanString($_POST['head_of_department'] ?? '', 120);
        $desc = Validator::cleanString($_POST['description'] ?? '', 1000);

        if ($code === '' || $name === '') {
            Session::setFlash('danger', 'Department code and name are required.');
        } else {
            try {
                if ($action === 'create') {
                    $pdo->prepare('INSERT INTO departments (code, name, faculty, head_of_department, description) VALUES (?, ?, ?, ?, ?)')
                        ->execute([$code, $name, $faculty ?: 'Faculty of Computing & Engineering', $hod ?: null, $desc ?: null]);
                    AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'department.created', 'department', (string) $pdo->lastInsertId(), "Created department {$code} - {$name}.", 'info');
                    Session::setFlash('success', "Department {$code} created successfully.");
                } else {
                    $pdo->prepare('UPDATE departments SET code = ?, name = ?, faculty = ?, head_of_department = ?, description = ? WHERE id = ?')
                        ->execute([$code, $name, $faculty, $hod ?: null, $desc ?: null, $id]);
                    AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'department.updated', 'department', (string) $id, "Updated department {$code} - {$name}.", 'info');
                    Session::setFlash('success', "Department {$code} updated.");
                }
            } catch (Throwable $e) {
                Session::setFlash('danger', 'Department code or name already exists.');
            }
        }
        redirect('/admin/departments.php');
    }

    if ($action === 'delete') {
        $id = (int) ($_POST['id'] ?? 0);
        try {
            $pdo->prepare('DELETE FROM departments WHERE id = ?')->execute([$id]);
            AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'department.deleted', 'department', (string) $id, "Deleted department ID {$id}.", 'warning');
            Session::setFlash('success', 'Department deleted.');
        } catch (Throwable $e) {
            Session::setFlash('danger', 'Cannot delete department while courses, students, or lecturers are assigned to it.');
        }
        redirect('/admin/departments.php');
    }
}

$departments = $pdo->query(
    'SELECT d.*,
            (SELECT COUNT(*) FROM students s WHERE s.department_id = d.id) AS student_count,
            (SELECT COUNT(*) FROM lecturers l WHERE l.department_id = d.id) AS lecturer_count,
            (SELECT COUNT(*) FROM courses c WHERE c.department_id = d.id) AS course_count
     FROM departments d ORDER BY d.name ASC'
)->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Manage Departments';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <div class="d-flex justify-content-between align-items-center mb-4">
            <div>
                <h1 class="h3 fw-bold mb-1">Academic Departments</h1>
                <p class="text-muted small mb-0">Create and administer university departments and department heads.</p>
            </div>
        </div>

        <div class="row g-4">
            <div class="col-lg-4">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3"><i class="bi bi-building-add text-primary me-2"></i>Add Department</h5>
                    <form method="POST" action="<?= e(appUrl('/admin/departments.php')) ?>">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="create">
                        <div class="mb-3">
                            <label class="form-label small fw-semibold">Department Code</label>
                            <input type="text" class="form-control font-mono" name="code" placeholder="e.g. SWE" required>
                        </div>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold">Department Name</label>
                            <input type="text" class="form-control" name="name" placeholder="e.g. Software Engineering" required>
                        </div>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold">Faculty</label>
                            <input type="text" class="form-control" name="faculty" value="Faculty of Computing & Mathematical Sciences">
                        </div>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold">Head of Department</label>
                            <input type="text" class="form-control" name="head_of_department" placeholder="e.g. Dr. Kofi Boateng">
                        </div>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold">Description</label>
                            <textarea class="form-control" name="description" rows="2"></textarea>
                        </div>
                        <button type="submit" class="btn btn-primary w-100">Create Department</button>
                    </form>
                </div>
            </div>

            <div class="col-lg-8">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Existing Departments (<?= count($departments) ?>)</h5>
                    <div class="table-responsive">
                        <table class="table table-hover align-middle">
                            <thead>
                                <tr>
                                    <th>Code</th>
                                    <th>Department &amp; Faculty</th>
                                    <th>HOD</th>
                                    <th>Metrics</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($departments as $d): ?>
                                    <tr>
                                        <td><span class="badge bg-primary font-mono"><?= e($d['code']) ?></span></td>
                                        <td>
                                            <div class="fw-semibold"><?= e($d['name']) ?></div>
                                            <div class="small text-muted"><?= e($d['faculty']) ?></div>
                                        </td>
                                        <td class="small"><?= e($d['head_of_department'] ?: 'Unassigned') ?></td>
                                        <td class="small">
                                            <span class="badge bg-light text-dark border"><?= (int)$d['student_count'] ?> Students</span>
                                            <span class="badge bg-light text-dark border"><?= (int)$d['lecturer_count'] ?> Lecturers</span>
                                            <span class="badge bg-light text-dark border"><?= (int)$d['course_count'] ?> Courses</span>
                                        </td>
                                        <td>
                                            <div class="d-flex gap-1">
                                                <button type="button" class="btn btn-outline-primary btn-sm" data-bs-toggle="modal" data-bs-target="#editDeptModal<?= (int)$d['id'] ?>">
                                                    <i class="bi bi-pencil"></i>
                                                </button>
                                                <form method="POST" action="<?= e(appUrl('/admin/departments.php')) ?>" class="m-0">
                                                    <?= Csrf::field() ?>
                                                    <input type="hidden" name="action" value="delete">
                                                    <input type="hidden" name="id" value="<?= (int)$d['id'] ?>">
                                                    <button type="submit" class="btn btn-outline-danger btn-sm" data-confirm="Delete department <?= e($d['code']) ?>?">
                                                        <i class="bi bi-trash"></i>
                                                    </button>
                                                </form>
                                            </div>
                                        </td>
                                    </tr>

                                    <div class="modal fade" id="editDeptModal<?= (int)$d['id'] ?>" tabindex="-1">
                                        <div class="modal-dialog">
                                            <form method="POST" action="<?= e(appUrl('/admin/departments.php')) ?>" class="modal-content">
                                                <?= Csrf::field() ?>
                                                <input type="hidden" name="action" value="update">
                                                <input type="hidden" name="id" value="<?= (int)$d['id'] ?>">
                                                <div class="modal-header">
                                                    <h5 class="modal-title">Edit Department <?= e($d['code']) ?></h5>
                                                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                                                </div>
                                                <div class="modal-body">
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Code</label>
                                                        <input type="text" class="form-control font-mono" name="code" value="<?= e($d['code']) ?>" required>
                                                    </div>
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Name</label>
                                                        <input type="text" class="form-control" name="name" value="<?= e($d['name']) ?>" required>
                                                    </div>
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Faculty</label>
                                                        <input type="text" class="form-control" name="faculty" value="<?= e($d['faculty']) ?>">
                                                    </div>
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Head of Department</label>
                                                        <input type="text" class="form-control" name="head_of_department" value="<?= e($d['head_of_department'] ?? '') ?>">
                                                    </div>
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Description</label>
                                                        <textarea class="form-control" name="description" rows="2"><?= e($d['description'] ?? '') ?></textarea>
                                                    </div>
                                                </div>
                                                <div class="modal-footer">
                                                    <button type="submit" class="btn btn-primary">Save Changes</button>
                                                </div>
                                            </form>
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
