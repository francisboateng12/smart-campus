<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;

$admin = Auth::requireRole('admin');
$pdo = Database::connection();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? '';
    if ($action === 'enrol_student') {
        $studentId = (int) ($_POST['student_id'] ?? 0);
        $courseId = (int) ($_POST['course_id'] ?? 0);
        if ($studentId > 0 && $courseId > 0) {
            $cStmt = $pdo->prepare('SELECT semester, academic_year FROM courses WHERE id = ? LIMIT 1');
            $cStmt->execute([$courseId]);
            $course = $cStmt->fetch();
            if ($course) {
                $pdo->prepare(
                    "INSERT IGNORE INTO enrolments (student_id, course_id, semester, academic_year, status)
                     VALUES (?, ?, ?, ?, 'enrolled')"
                )->execute([$studentId, $courseId, $course['semester'], $course['academic_year']]);
                AuditLogger::logAudit($pdo, (int) $admin['id'], 'admin', 'enrolment.created', 'enrolment', "{$studentId}:{$courseId}", "Enrolled student ID {$studentId} into course ID {$courseId}.", 'info');
                Session::setFlash('success', 'Student enrolled in course.');
            }
        }
        redirect('/admin/academics.php');
    }
}

$students = $pdo->query(
    'SELECT s.*, u.full_name, u.email, u.status AS account_status, d.code AS dept_code,
            (SELECT COUNT(*) FROM enrolments e WHERE e.student_id = s.id AND e.status = "enrolled") AS course_count
     FROM students s
     INNER JOIN users u ON u.id = s.user_id
     INNER JOIN departments d ON d.id = s.department_id
     ORDER BY s.id DESC'
)->fetchAll();

$courses = $pdo->query('SELECT id, code, title FROM courses ORDER BY code ASC')->fetchAll();

$results = $pdo->query(
    'SELECT r.*, c.code AS course_code, c.title AS course_title, s.student_number, u.full_name AS student_name
     FROM results r
     INNER JOIN courses c ON c.id = r.course_id
     INNER JOIN students s ON s.id = r.student_id
     INNER JOIN users u ON u.id = s.user_id
     ORDER BY r.updated_at DESC LIMIT 100'
)->fetchAll();

$attendance = $pdo->query(
    'SELECT a.*, c.code AS course_code, s.student_number, u.full_name AS student_name
     FROM attendance a
     INNER JOIN courses c ON c.id = a.course_id
     INNER JOIN students s ON s.id = a.student_id
     INNER JOIN users u ON u.id = s.user_id
     ORDER BY a.session_date DESC, a.id DESC LIMIT 100'
)->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Academic Records & Oversight';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Student Records, Attendance &amp; Results</h1>
        <p class="text-muted small mb-4">University-wide academic records oversight and course enrolment management.</p>

        <!-- Manual Enrolment Form -->
        <div class="scms-card p-4 mb-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-person-check text-primary me-2"></i>Enrol Student in Course</h6>
            <form method="POST" action="<?= e(appUrl('/admin/academics.php')) ?>" class="row g-2 align-items-end">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="enrol_student">
                <div class="col-md-5">
                    <label class="form-label small fw-semibold">Student</label>
                    <select class="form-select form-select-sm" name="student_id" required>
                        <option value="">-- Select Student --</option>
                        <?php foreach ($students as $st): ?>
                            <option value="<?= (int)$st['id'] ?>"><?= e($st['student_number'] . ' - ' . $st['full_name']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-5">
                    <label class="form-label small fw-semibold">Course</label>
                    <select class="form-select form-select-sm" name="course_id" required>
                        <option value="">-- Select Course --</option>
                        <?php foreach ($courses as $c): ?>
                            <option value="<?= (int)$c['id'] ?>"><?= e($c['code'] . ' - ' . $c['title']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-2">
                    <button type="submit" class="btn btn-primary btn-sm w-100">Enrol</button>
                </div>
            </form>
        </div>

        <ul class="nav nav-tabs mb-3" role="tablist">
            <li class="nav-item"><button class="nav-link active" data-bs-toggle="tab" data-bs-target="#tabStudents" type="button">Student Records (<?= count($students) ?>)</button></li>
            <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tabResults" type="button">Examination Results (<?= count($results) ?>)</button></li>
            <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tabAttendance" type="button">Attendance Records (<?= count($attendance) ?>)</button></li>
        </ul>

        <div class="tab-content">
            <div class="tab-pane fade show active" id="tabStudents">
                <div class="scms-card p-4">
                    <div class="table-responsive">
                        <table class="table table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>Student ID</th>
                                    <th>Full Name &amp; Email</th>
                                    <th>Dept / Programme</th>
                                    <th>Level</th>
                                    <th>Enrolled Courses</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($students)): ?>
                                    <tr><td colspan="6" class="text-center text-muted py-4">No students registered yet.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($students as $s): ?>
                                        <tr>
                                            <td class="font-mono fw-semibold"><?= e($s['student_number']) ?></td>
                                            <td>
                                                <div class="fw-semibold"><?= e($s['full_name']) ?></div>
                                                <div class="small text-muted"><?= e($s['email']) ?></div>
                                            </td>
                                            <td class="small"><?= e($s['dept_code']) ?> &bull; <?= e($s['programme']) ?></td>
                                            <td>Level <?= (int)$s['level_year'] ?></td>
                                            <td><span class="badge bg-primary-subtle text-primary"><?= (int)$s['course_count'] ?></span></td>
                                            <td><span class="badge bg-light text-dark border"><?= e($s['account_status']) ?></span></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <div class="tab-pane fade" id="tabResults">
                <div class="scms-card p-4">
                    <div class="table-responsive">
                        <table class="table table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>Student</th>
                                    <th>Course</th>
                                    <th>CA (40)</th>
                                    <th>Exam (60)</th>
                                    <th>Total</th>
                                    <th>Grade</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($results)): ?>
                                    <tr><td colspan="6" class="text-center text-muted py-4">No examination results uploaded yet.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($results as $r): ?>
                                        <tr>
                                            <td><span class="font-mono small"><?= e($r['student_number']) ?></span> &bull; <?= e($r['student_name']) ?></td>
                                            <td class="small"><?= e($r['course_code'] . ' - ' . $r['course_title']) ?></td>
                                            <td><?= e((string)$r['ca_score']) ?></td>
                                            <td><?= e((string)$r['exam_score']) ?></td>
                                            <td class="fw-bold"><?= e((string)$r['total_score']) ?></td>
                                            <td><span class="badge bg-primary"><?= e($r['grade']) ?></span></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <div class="tab-pane fade" id="tabAttendance">
                <div class="scms-card p-4">
                    <div class="table-responsive">
                        <table class="table table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Course</th>
                                    <th>Student</th>
                                    <th>Topic</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($attendance)): ?>
                                    <tr><td colspan="5" class="text-center text-muted py-4">No attendance records logged yet.</td></tr>
                                <?php else: ?>
                                    <?php foreach ($attendance as $a): ?>
                                        <?php
                                        $attBadge = match ($a['status']) {
                                            'present' => 'bg-success',
                                            'late' => 'bg-warning text-dark',
                                            'excused' => 'bg-info text-dark',
                                            default => 'bg-danger',
                                        };
                                        ?>
                                        <tr>
                                            <td class="small"><?= e($a['session_date']) ?></td>
                                            <td class="font-mono small fw-semibold"><?= e($a['course_code']) ?></td>
                                            <td class="small"><?= e($a['student_number'] . ' - ' . $a['student_name']) ?></td>
                                            <td class="small text-muted"><?= e($a['session_topic'] ?: '-') ?></td>
                                            <td><span class="badge <?= $attBadge ?> text-uppercase"><?= e($a['status']) ?></span></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
