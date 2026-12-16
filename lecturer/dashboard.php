<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;

$user = Auth::requireRole('lecturer');
$pdo = Database::connection();
$lecturerId = (int) ($user['lecturer_profile_id'] ?? 0);

$coursesStmt = $pdo->prepare(
    "SELECT c.*, d.code AS dept_code,
            (SELECT COUNT(*) FROM enrolments e WHERE e.course_id = c.id AND e.status = 'enrolled') AS student_count,
            (SELECT COUNT(*) FROM course_materials cm WHERE cm.course_id = c.id) AS material_count
     FROM courses c
     INNER JOIN departments d ON d.id = c.department_id
     WHERE c.lecturer_id = ?
     ORDER BY c.code ASC"
);
$coursesStmt->execute([$lecturerId]);
$courses = $coursesStmt->fetchAll();

$totalStudentsStmt = $pdo->prepare(
    "SELECT COUNT(DISTINCT e.student_id)
     FROM enrolments e
     INNER JOIN courses c ON c.id = e.course_id
     WHERE c.lecturer_id = ? AND e.status = 'enrolled'"
);
$totalStudentsStmt->execute([$lecturerId]);
$totalStudents = (int) $totalStudentsStmt->fetchColumn();

$attStmt = $pdo->prepare(
    "SELECT COUNT(*) AS total_rows,
            SUM(CASE WHEN a.status IN ('present','late') THEN 1 ELSE 0 END) AS present_rows
     FROM attendance a
     INNER JOIN courses c ON c.id = a.course_id
     WHERE c.lecturer_id = ?"
);
$attStmt->execute([$lecturerId]);
$attRow = $attStmt->fetch();
$attRate = ((int) ($attRow['total_rows'] ?? 0)) > 0
    ? round(((int) $attRow['present_rows'] / (int) $attRow['total_rows']) * 100, 1)
    : 0.0;

$gradedStmt = $pdo->prepare(
    "SELECT COUNT(*) FROM results r INNER JOIN courses c ON c.id = r.course_id WHERE c.lecturer_id = ?"
);
$gradedStmt->execute([$lecturerId]);
$gradedCount = (int) $gradedStmt->fetchColumn();

$annStmt = $pdo->prepare(
    "SELECT a.*, u.full_name AS author_name
     FROM announcements a
     INNER JOIN users u ON u.id = a.author_id
     WHERE a.target_role IN ('all', 'lecturer')
        OR a.department_id = ?
        OR a.author_id = ?
     ORDER BY a.is_pinned DESC, a.id DESC LIMIT 5"
);
$annStmt->execute([(int) $user['department_id'], (int) $user['id']]);
$announcements = $annStmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Lecturer Dashboard';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
            <div>
                <h1 class="h3 fw-bold mb-1">Welcome, <?= e(($user['lecturer_title'] ?? 'Lecturer') . ' ' . $user['full_name']) ?></h1>
                <p class="text-muted small mb-0">
                    Staff ID: <span class="font-mono"><?= e($user['identifier_code']) ?></span> &bull;
                    <?= e($user['department_name'] ?? '') ?>
                </p>
            </div>
            <div class="d-flex gap-2">
                <a href="<?= e(appUrl('/lecturer/attendance.php')) ?>" class="btn btn-outline-primary btn-sm">
                    <i class="bi bi-calendar-check me-1"></i> Mark Attendance
                </a>
                <a href="<?= e(appUrl('/lecturer/results.php')) ?>" class="btn btn-primary btn-sm">
                    <i class="bi bi-award me-1"></i> Upload Results
                </a>
            </div>
        </div>

        <div class="row g-3 mb-4">
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Assigned Courses</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= count($courses) ?></div>
                        </div>
                        <div class="stat-icon bg-primary bg-opacity-10 text-primary"><i class="bi bi-journal-bookmark"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Enrolled Students</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= $totalStudents ?></div>
                        </div>
                        <div class="stat-icon bg-success bg-opacity-10 text-success"><i class="bi bi-people"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Avg. Attendance</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= $attRate ?>%</div>
                        </div>
                        <div class="stat-icon bg-warning bg-opacity-10 text-warning"><i class="bi bi-calendar2-check"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Published Grades</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= $gradedCount ?></div>
                        </div>
                        <div class="stat-icon bg-info bg-opacity-10 text-info"><i class="bi bi-award"></i></div>
                    </div>
                </div>
            </div>
        </div>

        <div class="row g-4">
            <div class="col-lg-7">
                <div class="scms-card p-4 mb-4">
                    <h6 class="fw-bold mb-3"><i class="bi bi-bar-chart text-primary me-2"></i>Course Enrolment Overview</h6>
                    <canvas id="lecturerCourseChart" height="140"></canvas>
                </div>

                <div class="scms-card p-4">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <h6 class="fw-bold mb-0">My Assigned Courses</h6>
                        <a href="<?= e(appUrl('/lecturer/courses.php')) ?>" class="btn btn-outline-secondary btn-sm">Manage</a>
                    </div>
                    <?php if (empty($courses)): ?>
                        <div class="alert alert-info small mb-0">
                            No courses have been assigned to your lecturer profile yet. Ask the Administrator to assign courses in <strong>Courses</strong>.
                        </div>
                    <?php else: ?>
                        <div class="table-responsive">
                            <table class="table table-sm align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th>Code</th>
                                        <th>Course Title</th>
                                        <th>Students</th>
                                        <th>Materials</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($courses as $c): ?>
                                        <tr>
                                            <td class="font-mono fw-bold text-primary"><?= e($c['code']) ?></td>
                                            <td class="small fw-semibold"><?= e($c['title']) ?></td>
                                            <td><span class="badge bg-primary-subtle text-primary"><?= (int)$c['student_count'] ?></span></td>
                                            <td><span class="badge bg-secondary-subtle text-secondary"><?= (int)$c['material_count'] ?></span></td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </div>
            </div>

            <div class="col-lg-5">
                <div class="scms-card p-4 h-100">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <h6 class="fw-bold mb-0"><i class="bi bi-megaphone text-warning me-2"></i>Recent Announcements</h6>
                        <a href="<?= e(appUrl('/lecturer/announcements.php')) ?>" class="btn btn-outline-primary btn-sm">Post Notice</a>
                    </div>
                    <div class="d-flex flex-column gap-3">
                        <?php foreach ($announcements as $ann): ?>
                            <div class="p-3 rounded border bg-light">
                                <div class="fw-semibold small"><?= e($ann['title']) ?></div>
                                <p class="small text-muted mb-1 mt-1"><?= e(mb_strimwidth($ann['content'], 0, 120, '...')) ?></p>
                                <small class="text-muted" style="font-size: 0.72rem;"><?= e($ann['author_name']) ?> &bull; <?= e(date('M d, Y', strtotime($ann['created_at']))) ?></small>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        </div>
    </main>
</div>
<?php
$cLabels = json_encode(array_column($courses, 'code'));
$cCounts = json_encode(array_map('intval', array_column($courses, 'student_count')));
$extraScripts = <<<HTML
<script>
document.addEventListener('DOMContentLoaded', () => {
    const labels = {$cLabels};
    new Chart(document.getElementById('lecturerCourseChart'), {
        type: 'bar',
        data: {
            labels: labels.length ? labels : ['No Courses'],
            datasets: [{
                label: 'Enrolled Students',
                data: {$cCounts}.length ? {$cCounts} : [0],
                backgroundColor: '#1d4ed8',
                borderRadius: 6
            }]
        },
        options: { responsive: true, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
    });
});
</script>
HTML;
include __DIR__ . '/../includes/footer.php';
