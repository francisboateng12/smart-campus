<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;
use SCMS\Security\Validator;

$user = Auth::requireRole('lecturer');
$pdo = Database::connection();
$lecturerId = (int) ($user['lecturer_profile_id'] ?? 0);

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? '';
    if ($action === 'update_academic_info') {
        $title = Validator::cleanString($_POST['title'] ?? 'Lecturer', 50);
        $spec = Validator::cleanString($_POST['specialization'] ?? '', 150);
        $office = Validator::cleanString($_POST['office_location'] ?? '', 100);
        $pdo->prepare('UPDATE lecturers SET title = ?, specialization = ?, office_location = ? WHERE id = ?')
            ->execute([$title, $spec, $office, $lecturerId]);
        AuditLogger::logAudit($pdo, (int) $user['id'], 'lecturer', 'lecturer.academic_info_updated', 'lecturer', (string) $lecturerId, 'Updated lecturer academic title, specialization, and office location.', 'info');
        Session::setFlash('success', 'Academic profile information updated.');
        redirect('/lecturer/courses.php');
    }
    if ($action === 'update_course_desc') {
        $courseId = (int) ($_POST['course_id'] ?? 0);
        $desc = Validator::cleanString($_POST['description'] ?? '', 1000);
        $pdo->prepare('UPDATE courses SET description = ? WHERE id = ? AND lecturer_id = ?')
            ->execute([$desc, $courseId, $lecturerId]);
        Session::setFlash('success', 'Course syllabus summary updated.');
        redirect('/lecturer/courses.php?course_id=' . $courseId);
    }
}

$coursesStmt = $pdo->prepare(
    'SELECT c.*, d.code AS dept_code, d.name AS dept_name
     FROM courses c
     INNER JOIN departments d ON d.id = c.department_id
     WHERE c.lecturer_id = ?
     ORDER BY c.code ASC'
);
$coursesStmt->execute([$lecturerId]);
$courses = $coursesStmt->fetchAll();

$selectedCourseId = (int) ($_GET['course_id'] ?? ($courses[0]['id'] ?? 0));
$registeredStudents = [];
if ($selectedCourseId > 0) {
    $stStmt = $pdo->prepare(
        "SELECT s.student_number, s.level_year, s.programme, u.full_name, u.email, u.phone, e.enrolled_at
         FROM enrolments e
         INNER JOIN courses c ON c.id = e.course_id
         INNER JOIN students s ON s.id = e.student_id
         INNER JOIN users u ON u.id = s.user_id
         WHERE e.course_id = ? AND c.lecturer_id = ? AND e.status = 'enrolled'
         ORDER BY u.full_name ASC"
    );
    $stStmt->execute([$selectedCourseId, $lecturerId]);
    $registeredStudents = $stStmt->fetchAll();
}

$useDashboardLayout = true;
$pageTitle = 'Courses & Registered Students';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Assigned Courses &amp; Registered Students</h1>
        <p class="text-muted small mb-4">View your courses, manage academic office info, and inspect enrolled class rosters.</p>

        <div class="row g-4">
            <div class="col-lg-5">
                <div class="scms-card p-4 mb-4">
                    <h6 class="fw-bold mb-3"><i class="bi bi-person-badge text-primary me-2"></i>Academic Information</h6>
                    <form method="POST" action="<?= e(appUrl('/lecturer/courses.php')) ?>">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="update_academic_info">
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Academic Title</label>
                            <input type="text" class="form-control form-control-sm" name="title" value="<?= e($user['lecturer_title'] ?? 'Lecturer') ?>">
                        </div>
                        <div class="mb-2">
                            <label class="form-label small fw-semibold">Specialization</label>
                            <input type="text" class="form-control form-control-sm" name="specialization" value="<?= e($user['specialization'] ?? '') ?>">
                        </div>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold">Office Location</label>
                            <input type="text" class="form-control form-control-sm" name="office_location" value="<?= e($user['office_location'] ?? '') ?>" placeholder="e.g. CS Block Room 304">
                        </div>
                        <button type="submit" class="btn btn-primary btn-sm">Save Academic Info</button>
                    </form>
                </div>

                <div class="scms-card p-4">
                    <h6 class="fw-bold mb-3">Assigned Courses (<?= count($courses) ?>)</h6>
                    <?php if (empty($courses)): ?>
                        <p class="text-muted small mb-0">No courses assigned yet.</p>
                    <?php else: ?>
                        <div class="list-group">
                            <?php foreach ($courses as $c): ?>
                                <a href="<?= e(appUrl('/lecturer/courses.php?course_id=' . (int)$c['id'])) ?>"
                                   class="list-group-item list-group-item-action <?= (int)$c['id'] === $selectedCourseId ? 'active' : '' ?>">
                                    <div class="d-flex justify-content-between">
                                        <strong class="font-mono"><?= e($c['code']) ?></strong>
                                        <small><?= e($c['semester']) ?></small>
                                    </div>
                                    <div class="small"><?= e($c['title']) ?></div>
                                </a>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>

            <div class="col-lg-7">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Registered Students Roster (<?= count($registeredStudents) ?>)</h5>
                    <?php if (empty($registeredStudents)): ?>
                        <div class="text-muted small py-4 text-center border rounded bg-light">
                            No students enrolled in the selected course yet.
                        </div>
                    <?php else: ?>
                        <div class="table-responsive">
                            <table class="table table-hover align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th>Student ID</th>
                                        <th>Name &amp; Email</th>
                                        <th>Programme / Level</th>
                                        <th>Phone</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($registeredStudents as $st): ?>
                                        <tr>
                                            <td class="font-mono fw-semibold"><?= e($st['student_number']) ?></td>
                                            <td>
                                                <div class="fw-semibold"><?= e($st['full_name']) ?></div>
                                                <div class="small text-muted"><?= e($st['email']) ?></div>
                                            </td>
                                            <td class="small"><?= e($st['programme']) ?> (L<?= (int)$st['level_year'] ?>)</td>
                                            <td class="small"><?= e($st['phone']) ?></td>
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
