<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;

$user = Auth::requireRole('student');
$pdo = Database::connection();
$studentId = (int) ($user['student_profile_id'] ?? 0);

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? '';
    $courseId = (int) ($_POST['course_id'] ?? 0);

    if ($action === 'enrol' && $courseId > 0) {
        $cStmt = $pdo->prepare("SELECT id, code, semester, academic_year FROM courses WHERE id = ? AND status = 'active' LIMIT 1");
        $cStmt->execute([$courseId]);
        $course = $cStmt->fetch();
        if ($course) {
            $pdo->prepare(
                "INSERT IGNORE INTO enrolments (student_id, course_id, semester, academic_year, status)
                 VALUES (?, ?, ?, ?, 'enrolled')"
            )->execute([$studentId, $courseId, $course['semester'], $course['academic_year']]);
            AuditLogger::logAudit($pdo, (int) $user['id'], 'student', 'course.enrolled', 'course', (string) $courseId, "Student enrolled in {$course['code']}.", 'info');
            Session::setFlash('success', "Registered for {$course['code']}.");
        }
    } elseif ($action === 'drop' && $courseId > 0) {
        $pdo->prepare("DELETE FROM enrolments WHERE student_id = ? AND course_id = ? AND status = 'enrolled'")
            ->execute([$studentId, $courseId]);
        Session::setFlash('info', 'Course dropped from active registrations.');
    }
    redirect('/student/courses.php');
}

$registeredStmt = $pdo->prepare(
    "SELECT c.*, d.code AS dept_code, u.full_name AS lecturer_name, e.enrolled_at
     FROM enrolments e
     INNER JOIN courses c ON c.id = e.course_id
     INNER JOIN departments d ON d.id = c.department_id
     LEFT JOIN lecturers l ON l.id = c.lecturer_id
     LEFT JOIN users u ON u.id = l.user_id
     WHERE e.student_id = ? AND e.status = 'enrolled'
     ORDER BY c.code ASC"
);
$registeredStmt->execute([$studentId]);
$registered = $registeredStmt->fetchAll();

$availableStmt = $pdo->prepare(
    "SELECT c.*, d.code AS dept_code, u.full_name AS lecturer_name
     FROM courses c
     INNER JOIN departments d ON d.id = c.department_id
     LEFT JOIN lecturers l ON l.id = c.lecturer_id
     LEFT JOIN users u ON u.id = l.user_id
     WHERE c.status = 'active'
       AND c.id NOT IN (SELECT course_id FROM enrolments WHERE student_id = ? AND status = 'enrolled')
     ORDER BY c.code ASC"
);
$availableStmt->execute([$studentId]);
$available = $availableStmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Registered Courses';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Registered Courses &amp; Registration</h1>
        <p class="text-muted small mb-4">View your enrolled semester courses or register for available university courses.</p>

        <div class="scms-card p-4 mb-4">
            <h5 class="fw-bold mb-3">My Registered Courses (<?= count($registered) ?>)</h5>
            <?php if (empty($registered)): ?>
                <div class="alert alert-info small mb-0">You have not registered for any courses yet. Select from available courses below!</div>
            <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Code</th>
                                <th>Title</th>
                                <th>Dept</th>
                                <th>Credits</th>
                                <th>Lecturer</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($registered as $c): ?>
                                <tr>
                                    <td class="font-mono fw-bold text-primary"><?= e($c['code']) ?></td>
                                    <td>
                                        <div class="fw-semibold"><?= e($c['title']) ?></div>
                                        <div class="small text-muted"><?= e($c['semester'] . ' &bull; ' . $c['academic_year']) ?></div>
                                    </td>
                                    <td class="small"><?= e($c['dept_code']) ?></td>
                                    <td><?= (int)$c['credit_units'] ?></td>
                                    <td class="small"><?= e($c['lecturer_name'] ?: 'TBA') ?></td>
                                    <td>
                                        <form method="POST" action="<?= e(appUrl('/student/courses.php')) ?>" class="m-0">
                                            <?= Csrf::field() ?>
                                            <input type="hidden" name="action" value="drop">
                                            <input type="hidden" name="course_id" value="<?= (int)$c['id'] ?>">
                                            <button type="submit" class="btn btn-outline-danger btn-sm" data-confirm="Drop <?= e($c['code']) ?>?">Drop</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>

        <div class="scms-card p-4">
            <h5 class="fw-bold mb-3">Available Courses for Registration (<?= count($available) ?>)</h5>
            <?php if (empty($available)): ?>
                <p class="text-muted small mb-0">You are registered in all currently available courses.</p>
            <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Code</th>
                                <th>Course Title</th>
                                <th>Department</th>
                                <th>Credits</th>
                                <th>Lecturer</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($available as $c): ?>
                                <tr>
                                    <td class="font-mono fw-semibold"><?= e($c['code']) ?></td>
                                    <td>
                                        <div class="fw-semibold"><?= e($c['title']) ?></div>
                                        <div class="small text-muted"><?= e($c['description'] ?? '') ?></div>
                                    </td>
                                    <td class="small"><?= e($c['dept_code']) ?></td>
                                    <td><?= (int)$c['credit_units'] ?></td>
                                    <td class="small"><?= e($c['lecturer_name'] ?: 'TBA') ?></td>
                                    <td>
                                        <form method="POST" action="<?= e(appUrl('/student/courses.php')) ?>" class="m-0">
                                            <?= Csrf::field() ?>
                                            <input type="hidden" name="action" value="enrol">
                                            <input type="hidden" name="course_id" value="<?= (int)$c['id'] ?>">
                                            <button type="submit" class="btn btn-primary btn-sm">Enrol</button>
                                        </form>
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
