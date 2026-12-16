<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;
use SCMS\Services\AcademicHelper;
use SCMS\Services\NotificationService;

$user = Auth::requireRole('lecturer');
$pdo = Database::connection();
$lecturerId = (int) ($user['lecturer_profile_id'] ?? 0);

$coursesStmt = $pdo->prepare('SELECT id, code, title, semester, academic_year FROM courses WHERE lecturer_id = ? ORDER BY code ASC');
$coursesStmt->execute([$lecturerId]);
$courses = $coursesStmt->fetchAll();
$ownedMap = [];
foreach ($courses as $c) {
    $ownedMap[(int) $c['id']] = $c;
}

$selectedCourseId = (int) ($_GET['course_id'] ?? $_POST['course_id'] ?? ($courses[0]['id'] ?? 0));

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    if (!isset($ownedMap[$selectedCourseId])) {
        Session::setFlash('danger', 'Unauthorized course selection.');
        redirect('/lecturer/results.php');
    }

    $course = $ownedMap[$selectedCourseId];
    $caScores = $_POST['ca_score'] ?? [];
    $examScores = $_POST['exam_score'] ?? [];

    $upsert = $pdo->prepare(
        'INSERT INTO results (course_id, student_id, uploaded_by, semester, academic_year, ca_score, exam_score, total_score, grade, grade_point, remarks, published_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE
           uploaded_by = VALUES(uploaded_by),
           ca_score = VALUES(ca_score),
           exam_score = VALUES(exam_score),
           total_score = VALUES(total_score),
           grade = VALUES(grade),
           grade_point = VALUES(grade_point),
           remarks = VALUES(remarks),
           published_at = UTC_TIMESTAMP()'
    );

    $saved = 0;
    foreach ($caScores as $studentId => $caRaw) {
        $sid = (int) $studentId;
        if ($caRaw === '' && ($examScores[$studentId] ?? '') === '') {
            continue;
        }
        $ca = max(0.0, min(40.0, (float) $caRaw));
        $exam = max(0.0, min(60.0, (float) ($examScores[$studentId] ?? 0)));
        $calc = AcademicHelper::calculateGrade($ca, $exam);

        $upsert->execute([
            $selectedCourseId,
            $sid,
            (int) $user['id'],
            $course['semester'],
            $course['academic_year'],
            $ca,
            $exam,
            $calc['total'],
            $calc['grade'],
            $calc['point'],
            $calc['remarks'],
        ]);

        // Notify student
        $uidStmt = $pdo->prepare('SELECT user_id FROM students WHERE id = ? LIMIT 1');
        $uidStmt->execute([$sid]);
        $stuUserId = (int) $uidStmt->fetchColumn();
        if ($stuUserId > 0) {
            NotificationService::notify(
                $pdo,
                $stuUserId,
                'Examination Result Published: ' . $course['code'],
                "Your grade for {$course['code']} ({$course['title']}) has been published: {$calc['total']}% ({$calc['grade']}).",
                'academic',
                '/student/results.php'
            );
        }
        $saved++;
    }

    AuditLogger::logAudit($pdo, (int) $user['id'], 'lecturer', 'results.uploaded', 'course', (string) $selectedCourseId, "Published/updated {$saved} examination results for {$course['code']}.", 'info');
    Session::setFlash('success', "Published {$saved} examination result(s) for {$course['code']}.");
    redirect('/lecturer/results.php?course_id=' . $selectedCourseId);
}

$roster = [];
if ($selectedCourseId > 0 && isset($ownedMap[$selectedCourseId])) {
    $course = $ownedMap[$selectedCourseId];
    $rStmt = $pdo->prepare(
        "SELECT s.id AS student_id, s.student_number, u.full_name,
                r.ca_score, r.exam_score, r.total_score, r.grade, r.grade_point
         FROM enrolments e
         INNER JOIN students s ON s.id = e.student_id
         INNER JOIN users u ON u.id = s.user_id
         LEFT JOIN results r ON r.student_id = s.id AND r.course_id = e.course_id AND r.academic_year = ? AND r.semester = ?
         WHERE e.course_id = ? AND e.status = 'enrolled'
         ORDER BY u.full_name ASC"
    );
    $rStmt->execute([$course['academic_year'], $course['semester'], $selectedCourseId]);
    $roster = $rStmt->fetchAll();
}

$useDashboardLayout = true;
$pageTitle = 'Upload Examination Results';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Upload Examination Results</h1>
        <p class="text-muted small mb-4">Enter Continuous Assessment (0&ndash;40) and Final Exam (0&ndash;60) scores. Grades &amp; GPAs are computed automatically.</p>

        <div class="scms-card p-3 mb-4">
            <form method="GET" action="<?= e(appUrl('/lecturer/results.php')) ?>" class="row g-2 align-items-end">
                <div class="col-md-9">
                    <label class="form-label small fw-semibold">Select Assigned Course</label>
                    <select class="form-select form-select-sm" name="course_id">
                        <?php foreach ($courses as $c): ?>
                            <option value="<?= (int)$c['id'] ?>" <?= (int)$c['id'] === $selectedCourseId ? 'selected' : '' ?>>
                                <?= e($c['code'] . ' - ' . $c['title'] . ' (' . $c['semester'] . ' ' . $c['academic_year'] . ')') ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-3">
                    <button type="submit" class="btn btn-primary btn-sm w-100">Load Gradebook</button>
                </div>
            </form>
        </div>

        <div class="scms-card p-4">
            <?php if (empty($roster)): ?>
                <div class="alert alert-info small mb-0">No students enrolled in this course yet.</div>
            <?php else: ?>
                <form method="POST" action="<?= e(appUrl('/lecturer/results.php')) ?>">
                    <?= Csrf::field() ?>
                    <input type="hidden" name="course_id" value="<?= $selectedCourseId ?>">
                    <div class="table-responsive">
                        <table class="table table-hover align-middle">
                            <thead>
                                <tr>
                                    <th>Student ID</th>
                                    <th>Student Name</th>
                                    <th style="width: 130px;">CA (0-40)</th>
                                    <th style="width: 130px;">Exam (0-60)</th>
                                    <th>Current Total</th>
                                    <th>Grade</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($roster as $row): ?>
                                    <?php $sid = (int) $row['student_id']; ?>
                                    <tr>
                                        <td class="font-mono small fw-semibold"><?= e($row['student_number']) ?></td>
                                        <td class="small fw-semibold"><?= e($row['full_name']) ?></td>
                                        <td>
                                            <input type="number" step="0.5" min="0" max="40" class="form-control form-control-sm" name="ca_score[<?= $sid ?>]" value="<?= $row['ca_score'] !== null ? e((string)$row['ca_score']) : '' ?>" placeholder="0-40">
                                        </td>
                                        <td>
                                            <input type="number" step="0.5" min="0" max="60" class="form-control form-control-sm" name="exam_score[<?= $sid ?>]" value="<?= $row['exam_score'] !== null ? e((string)$row['exam_score']) : '' ?>" placeholder="0-60">
                                        </td>
                                        <td class="fw-bold"><?= $row['total_score'] !== null ? e((string)$row['total_score']) . '%' : '-' ?></td>
                                        <td>
                                            <?php if ($row['grade']): ?>
                                                <span class="badge bg-primary"><?= e($row['grade']) ?></span>
                                            <?php else: ?>
                                                <span class="text-muted small">Pending</span>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                    <button type="submit" class="btn btn-primary mt-2">
                        <i class="bi bi-cloud-upload me-1"></i> Publish &amp; Notify Students
                    </button>
                </form>
            <?php endif; ?>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
