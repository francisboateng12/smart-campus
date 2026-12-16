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
        $code = strtoupper(Validator::cleanString($_POST['code'] ?? '', 24));
        $title = Validator::cleanString($_POST['title'] ?? '', 180);
        $description = Validator::cleanString($_POST['description'] ?? '', 1000);
        $deptId = (int) ($_POST['department_id'] ?? 0);
        $lecturerId = (int) ($_POST['lecturer_id'] ?? 0);
        $credits = max(1, min(12, (int) ($_POST['credit_units'] ?? 3)));
        $semester = in_array($_POST['semester'] ?? '', ['Semester 1', 'Semester 2', 'Summer'], true) ? $_POST['semester'] : 'Semester 1';
        $academicYear = Validator::cleanString($_POST['academic_year'] ?? '2026/2027', 20);
        $levelYear = (int) ($_POST['level_year'] ?? 100);

        if ($code === '' || $title === '' || $deptId <= 0) {
            Session::setFlash('danger', 'Course code, title, and department are required.');
        } else {
            try {
                $lecVal = $lecturerId > 0 ? $lecturerId : null;
                if ($action === 'create') {
                    $pdo->prepare(
                        'INSERT INTO courses (code, title, description, department_id, lecturer_id, credit_units, semester, academic_year, level_year)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
                    )->execute([$code, $title, $description ?: null, $deptId, $lecVal, $credits, $semester, $academicYear, $levelYear]);
                    AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'course.created', 'course', (string) $pdo->lastInsertId(), "Created course {$code} - {$title}.", 'info');
                    Session::setFlash('success', "Course {$code} created.");
                } else {
                    $pdo->prepare(
                        'UPDATE courses SET code = ?, title = ?, description = ?, department_id = ?, lecturer_id = ?, credit_units = ?, semester = ?, academic_year = ?, level_year = ? WHERE id = ?'
                    )->execute([$code, $title, $description ?: null, $deptId, $lecVal, $credits, $semester, $academicYear, $levelYear, $id]);
                    AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'course.updated', 'course', (string) $id, "Updated course {$code} - {$title}.", 'info');
                    Session::setFlash('success', "Course {$code} updated.");
                }
            } catch (Throwable $e) {
                Session::setFlash('danger', 'Failed to save course (course code may already exist).');
            }
        }
        redirect('/admin/courses.php');
    }

    if ($action === 'delete') {
        $id = (int) ($_POST['id'] ?? 0);
        $pdo->prepare('DELETE FROM courses WHERE id = ?')->execute([$id]);
        AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'course.deleted', 'course', (string) $id, "Deleted course ID {$id}.", 'warning');
        Session::setFlash('success', 'Course removed.');
        redirect('/admin/courses.php');
    }
}

$departments = $pdo->query('SELECT id, code, name FROM departments ORDER BY name ASC')->fetchAll();
$lecturers = $pdo->query(
    "SELECT l.id, u.full_name, l.staff_number, d.code AS dept_code
     FROM lecturers l
     INNER JOIN users u ON u.id = l.user_id
     INNER JOIN departments d ON d.id = l.department_id
     WHERE u.status = 'active'
     ORDER BY u.full_name ASC"
)->fetchAll();

$courses = $pdo->query(
    'SELECT c.*, d.code AS dept_code, d.name AS dept_name, u.full_name AS lecturer_name,
            (SELECT COUNT(*) FROM enrolments e WHERE e.course_id = c.id AND e.status = "enrolled") AS enrolled_count
     FROM courses c
     INNER JOIN departments d ON d.id = c.department_id
     LEFT JOIN lecturers l ON l.id = c.lecturer_id
     LEFT JOIN users u ON u.id = l.user_id
     ORDER BY c.code ASC'
)->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Manage Courses';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Course Catalog &amp; Lecturer Assignment</h1>
        <p class="text-muted small mb-4">Create academic courses, allocate credit units, and assign lecturers.</p>

        <div class="row g-4">
            <div class="col-lg-4">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3"><i class="bi bi-journal-plus text-primary me-2"></i>Create Course</h5>
                    <form method="POST" action="<?= e(appUrl('/admin/courses.php')) ?>">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="create">
                        <div class="row g-2 mb-2">
                            <div class="col-5">
                                <label class="form-label small fw-semibold">Code</label>
                                <input type="text" class="form-control font-mono" name="code" placeholder="CSC420" required>
                            </div>
                            <div class="col-4">
                                <label class="form-label small fw-semibold">Level</label>
                                <select class="form-select" name="level_year">
                                    <?php foreach ([100, 200, 300, 400] as $lvl): ?>
                                        <option value="<?= $lvl ?>"><?= $lvl ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="col-3">
                                <label class="form-label small fw-semibold">Credits</label>
                                <input type="number" class="form-control" name="credit_units" value="3" min="1" max="12">
                            </div>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Course Title</label>
                            <input type="text" class="form-control" name="title" placeholder="e.g. Network & Cloud Security" required>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Department</label>
                            <select class="form-select" name="department_id" required>
                                <option value="">-- Select Department --</option>
                                <?php foreach ($departments as $d): ?>
                                    <option value="<?= (int)$d['id'] ?>"><?= e($d['code'] . ' - ' . $d['name']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Assigned Lecturer</label>
                            <select class="form-select" name="lecturer_id">
                                <option value="0">-- Unassigned --</option>
                                <?php foreach ($lecturers as $lec): ?>
                                    <option value="<?= (int)$lec['id'] ?>"><?= e($lec['full_name'] . ' (' . $lec['staff_number'] . ')') ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="row g-2 mb-2">
                            <div class="col-6">
                                <label class="form-label small fw-semibold">Semester</label>
                                <select class="form-select" name="semester">
                                    <option value="Semester 1">Semester 1</option>
                                    <option value="Semester 2">Semester 2</option>
                                    <option value="Summer">Summer</option>
                                </select>
                            </div>
                            <div class="col-6">
                                <label class="form-label small fw-semibold">Academic Year</label>
                                <input type="text" class="form-control" name="academic_year" value="2026/2027">
                            </div>
                        </div>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold">Description</label>
                            <textarea class="form-control" name="description" rows="2"></textarea>
                        </div>
                        <button type="submit" class="btn btn-primary w-100">Create Course</button>
                    </form>
                </div>
            </div>

            <div class="col-lg-8">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Active Courses (<?= count($courses) ?>)</h5>
                    <div class="table-responsive">
                        <table class="table table-hover align-middle">
                            <thead>
                                <tr>
                                    <th>Course</th>
                                    <th>Department</th>
                                    <th>Lecturer</th>
                                    <th>Enrolled</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($courses as $c): ?>
                                    <tr>
                                        <td>
                                            <div class="fw-bold font-mono text-primary"><?= e($c['code']) ?> <span class="badge bg-light text-dark border fw-normal">L<?= (int)$c['level_year'] ?> &bull; <?= (int)$c['credit_units'] ?> Cr</span></div>
                                            <div class="small fw-semibold"><?= e($c['title']) ?></div>
                                            <div class="text-muted" style="font-size: 0.74rem;"><?= e($c['semester'] . ' &bull; ' . $c['academic_year']) ?></div>
                                        </td>
                                        <td class="small"><?= e($c['dept_code']) ?></td>
                                        <td class="small"><?= e($c['lecturer_name'] ?: 'Unassigned') ?></td>
                                        <td><span class="badge bg-info-subtle text-info border border-info-subtle"><?= (int)$c['enrolled_count'] ?></span></td>
                                        <td>
                                            <div class="d-flex gap-1">
                                                <button type="button" class="btn btn-outline-primary btn-sm" data-bs-toggle="modal" data-bs-target="#editCourseModal<?= (int)$c['id'] ?>">
                                                    <i class="bi bi-pencil"></i>
                                                </button>
                                                <form method="POST" action="<?= e(appUrl('/admin/courses.php')) ?>" class="m-0">
                                                    <?= Csrf::field() ?>
                                                    <input type="hidden" name="action" value="delete">
                                                    <input type="hidden" name="id" value="<?= (int)$c['id'] ?>">
                                                    <button type="submit" class="btn btn-outline-danger btn-sm" data-confirm="Delete course <?= e($c['code']) ?>?">
                                                        <i class="bi bi-trash"></i>
                                                    </button>
                                                </form>
                                            </div>
                                        </td>
                                    </tr>

                                    <div class="modal fade" id="editCourseModal<?= (int)$c['id'] ?>" tabindex="-1">
                                        <div class="modal-dialog">
                                            <form method="POST" action="<?= e(appUrl('/admin/courses.php')) ?>" class="modal-content">
                                                <?= Csrf::field() ?>
                                                <input type="hidden" name="action" value="update">
                                                <input type="hidden" name="id" value="<?= (int)$c['id'] ?>">
                                                <div class="modal-header">
                                                    <h5 class="modal-title">Edit Course <?= e($c['code']) ?></h5>
                                                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                                                </div>
                                                <div class="modal-body">
                                                    <div class="row g-2 mb-2">
                                                        <div class="col-6">
                                                            <label class="form-label small fw-semibold">Code</label>
                                                            <input type="text" class="form-control font-mono" name="code" value="<?= e($c['code']) ?>" required>
                                                        </div>
                                                        <div class="col-3">
                                                            <label class="form-label small fw-semibold">Level</label>
                                                            <input type="number" class="form-control" name="level_year" value="<?= (int)$c['level_year'] ?>">
                                                        </div>
                                                        <div class="col-3">
                                                            <label class="form-label small fw-semibold">Credits</label>
                                                            <input type="number" class="form-control" name="credit_units" value="<?= (int)$c['credit_units'] ?>">
                                                        </div>
                                                    </div>
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Title</label>
                                                        <input type="text" class="form-control" name="title" value="<?= e($c['title']) ?>" required>
                                                    </div>
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Department</label>
                                                        <select class="form-select" name="department_id">
                                                            <?php foreach ($departments as $d): ?>
                                                                <option value="<?= (int)$d['id'] ?>" <?= (int)$d['id'] === (int)$c['department_id'] ? 'selected' : '' ?>><?= e($d['code'] . ' - ' . $d['name']) ?></option>
                                                            <?php endforeach; ?>
                                                        </select>
                                                    </div>
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Assigned Lecturer</label>
                                                        <select class="form-select" name="lecturer_id">
                                                            <option value="0">-- Unassigned --</option>
                                                            <?php foreach ($lecturers as $lec): ?>
                                                                <option value="<?= (int)$lec['id'] ?>" <?= (int)$lec['id'] === (int)$c['lecturer_id'] ? 'selected' : '' ?>><?= e($lec['full_name'] . ' (' . $lec['staff_number'] . ')') ?></option>
                                                            <?php endforeach; ?>
                                                        </select>
                                                    </div>
                                                    <div class="row g-2 mb-2">
                                                        <div class="col-6">
                                                            <label class="form-label small fw-semibold">Semester</label>
                                                            <select class="form-select" name="semester">
                                                                <?php foreach (['Semester 1', 'Semester 2', 'Summer'] as $sem): ?>
                                                                    <option value="<?= $sem ?>" <?= $sem === $c['semester'] ? 'selected' : '' ?>><?= $sem ?></option>
                                                                <?php endforeach; ?>
                                                            </select>
                                                        </div>
                                                        <div class="col-6">
                                                            <label class="form-label small fw-semibold">Academic Year</label>
                                                            <input type="text" class="form-control" name="academic_year" value="<?= e($c['academic_year']) ?>">
                                                        </div>
                                                    </div>
                                                    <div class="mb-2">
                                                        <label class="form-label small fw-semibold">Description</label>
                                                        <textarea class="form-control" name="description" rows="2"><?= e($c['description'] ?? '') ?></textarea>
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
