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

$coursesStmt = $pdo->prepare('SELECT id, code, title FROM courses WHERE lecturer_id = ? ORDER BY code ASC');
$coursesStmt->execute([$lecturerId]);
$courses = $coursesStmt->fetchAll();
$ownedIds = array_map('intval', array_column($courses, 'id'));

$selectedCourseId = (int) ($_GET['course_id'] ?? $_POST['course_id'] ?? ($courses[0]['id'] ?? 0));
$sessionDate = Validator::cleanString($_GET['session_date'] ?? $_POST['session_date'] ?? date('Y-m-d'), 10);

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    if (!in_array($selectedCourseId, $ownedIds, true)) {
        Session::setFlash('danger', 'Unauthorized course selection.');
        redirect('/lecturer/attendance.php');
    }

    $topic = Validator::cleanString($_POST['session_topic'] ?? '', 180);
    $statuses = $_POST['status'] ?? [];
    $remarks = $_POST['remarks'] ?? [];

    $upsert = $pdo->prepare(
        'INSERT INTO attendance (course_id, student_id, marked_by, session_date, session_topic, status, remarks)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
           marked_by = VALUES(marked_by),
           session_topic = VALUES(session_topic),
           status = VALUES(status),
           remarks = VALUES(remarks)'
    );

    $count = 0;
    foreach ($statuses as $studentId => $stVal) {
        $sid = (int) $studentId;
        $status = in_array($stVal, ['present', 'absent', 'late', 'excused'], true) ? $stVal : 'present';
        $rem = Validator::cleanString((string) ($remarks[$studentId] ?? ''), 255);
        $upsert->execute([$selectedCourseId, $sid, (int) $user['id'], $sessionDate, $topic ?: null, $status, $rem ?: null]);
        $count++;
    }

    AuditLogger::logAudit($pdo, (int) $user['id'], 'lecturer', 'attendance.recorded', 'course', (string) $selectedCourseId, "Recorded attendance for {$count} students on {$sessionDate}.", 'info');
    Session::setFlash('success', "Attendance saved for {$count} student(s) on {$sessionDate}.");
    redirect('/lecturer/attendance.php?course_id=' . $selectedCourseId . '&session_date=' . urlencode($sessionDate));
}

$enrolledStudents = [];
$existingMap = [];
$recentHistory = [];
if ($selectedCourseId > 0 && in_array($selectedCourseId, $ownedIds, true)) {
    $stStmt = $pdo->prepare(
        "SELECT s.id AS student_id, s.student_number, u.full_name
         FROM enrolments e
         INNER JOIN students s ON s.id = e.student_id
         INNER JOIN users u ON u.id = s.user_id
         WHERE e.course_id = ? AND e.status = 'enrolled'
         ORDER BY u.full_name ASC"
    );
    $stStmt->execute([$selectedCourseId]);
    $enrolledStudents = $stStmt->fetchAll();

    $exStmt = $pdo->prepare('SELECT student_id, status, remarks, session_topic FROM attendance WHERE course_id = ? AND session_date = ?');
    $exStmt->execute([$selectedCourseId, $sessionDate]);
    foreach ($exStmt->fetchAll() as $row) {
        $existingMap[(int) $row['student_id']] = $row;
    }

    $histStmt = $pdo->prepare(
        "SELECT session_date, session_topic,
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'present' THEN 1 ELSE 0 END) AS present_cnt
         FROM attendance
         WHERE course_id = ?
         GROUP BY session_date, session_topic
         ORDER BY session_date DESC LIMIT 10"
    );
    $histStmt->execute([$selectedCourseId]);
    $recentHistory = $histStmt->fetchAll();
}

$useDashboardLayout = true;
$pageTitle = 'Record Student Attendance';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Record Student Attendance</h1>
        <p class="text-muted small mb-4">Mark class attendance per session date and monitor attendance trends.</p>

        <div class="scms-card p-3 mb-4">
            <form method="GET" action="<?= e(appUrl('/lecturer/attendance.php')) ?>" class="row g-2 align-items-end">
                <div class="col-md-6">
                    <label class="form-label small fw-semibold">Course</label>
                    <select class="form-select form-select-sm" name="course_id">
                        <?php foreach ($courses as $c): ?>
                            <option value="<?= (int)$c['id'] ?>" <?= (int)$c['id'] === $selectedCourseId ? 'selected' : '' ?>>
                                <?= e($c['code'] . ' - ' . $c['title']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-4">
                    <label class="form-label small fw-semibold">Session Date</label>
                    <input type="date" class="form-control form-control-sm" name="session_date" value="<?= e($sessionDate) ?>">
                </div>
                <div class="col-md-2">
                    <button type="submit" class="btn btn-primary btn-sm w-100">Load Roster</button>
                </div>
            </form>
        </div>

        <div class="row g-4">
            <div class="col-lg-8">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Attendance Register &mdash; <?= e($sessionDate) ?></h5>
                    <?php if (empty($enrolledStudents)): ?>
                        <div class="alert alert-info small mb-0">No students enrolled in this course yet.</div>
                    <?php else: ?>
                        <form method="POST" action="<?= e(appUrl('/lecturer/attendance.php')) ?>">
                            <?= Csrf::field() ?>
                            <input type="hidden" name="course_id" value="<?= $selectedCourseId ?>">
                            <input type="hidden" name="session_date" value="<?= e($sessionDate) ?>">
                            <div class="mb-3">
                                <label class="form-label small fw-semibold">Lecture Topic / Session Title</label>
                                <?php $firstTopic = reset($existingMap)['session_topic'] ?? ''; ?>
                                <input type="text" class="form-control form-control-sm" name="session_topic" value="<?= e((string)$firstTopic) ?>" placeholder="e.g. Lecture 4: Public-Key Infrastructure">
                            </div>

                            <div class="table-responsive">
                                <table class="table table-sm align-middle">
                                    <thead>
                                        <tr>
                                            <th>Student ID</th>
                                            <th>Student Name</th>
                                            <th>Status</th>
                                            <th>Remarks</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <?php foreach ($enrolledStudents as $st): ?>
                                            <?php
                                            $sid = (int) $st['student_id'];
                                            $curStatus = $existingMap[$sid]['status'] ?? 'present';
                                            $curRem = $existingMap[$sid]['remarks'] ?? '';
                                            ?>
                                            <tr>
                                                <td class="font-mono small fw-semibold"><?= e($st['student_number']) ?></td>
                                                <td class="small"><?= e($st['full_name']) ?></td>
                                                <td>
                                                    <select class="form-select form-select-sm" name="status[<?= $sid ?>]">
                                                        <?php foreach (['present' => 'Present', 'late' => 'Late', 'excused' => 'Excused', 'absent' => 'Absent'] as $val => $lbl): ?>
                                                            <option value="<?= $val ?>" <?= $curStatus === $val ? 'selected' : '' ?>><?= $lbl ?></option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                </td>
                                                <td>
                                                    <input type="text" class="form-control form-control-sm" name="remarks[<?= $sid ?>]" value="<?= e($curRem) ?>" placeholder="Optional note">
                                                </td>
                                            </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                            <button type="submit" class="btn btn-primary mt-2">
                                <i class="bi bi-check2-all me-1"></i> Save Attendance Register
                            </button>
                        </form>
                    <?php endif; ?>
                </div>
            </div>

            <div class="col-lg-4">
                <div class="scms-card p-4">
                    <h6 class="fw-bold mb-3">Recent Sessions</h6>
                    <?php if (empty($recentHistory)): ?>
                        <p class="text-muted small mb-0">No attendance logged for this course yet.</p>
                    <?php else: ?>
                        <div class="list-group list-group-flush">
                            <?php foreach ($recentHistory as $h): ?>
                                <a href="<?= e(appUrl('/lecturer/attendance.php?course_id=' . $selectedCourseId . '&session_date=' . urlencode($h['session_date']))) ?>" class="list-group-item list-group-item-action px-0">
                                    <div class="d-flex justify-content-between small fw-semibold">
                                        <span><?= e($h['session_date']) ?></span>
                                        <span class="badge bg-success-subtle text-success"><?= (int)$h['present_cnt'] ?>/<?= (int)$h['total'] ?> Present</span>
                                    </div>
                                    <div class="text-muted" style="font-size: 0.74rem;"><?= e($h['session_topic'] ?: 'General Lecture') ?></div>
                                </a>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
