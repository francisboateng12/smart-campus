<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;
use SCMS\Services\NotificationService;

$user = Auth::requireRole('student');
$pdo = Database::connection();
$studentId = (int) ($user['student_profile_id'] ?? 0);

$coursesStmt = $pdo->prepare(
    "SELECT c.id, c.code, c.title, c.credit_units, d.code AS dept_code, u.full_name AS lecturer_name
     FROM enrolments e
     INNER JOIN courses c ON c.id = e.course_id
     INNER JOIN departments d ON d.id = c.department_id
     LEFT JOIN lecturers l ON l.id = c.lecturer_id
     LEFT JOIN users u ON u.id = l.user_id
     WHERE e.student_id = ? AND e.status = 'enrolled'
     ORDER BY c.code ASC"
);
$coursesStmt->execute([$studentId]);
$enrolledCourses = $coursesStmt->fetchAll();

// Results & GPA
$resStmt = $pdo->prepare(
    'SELECT r.*, c.code AS course_code, c.title AS course_title, c.credit_units
     FROM results r
     INNER JOIN courses c ON c.id = r.course_id
     WHERE r.student_id = ?
     ORDER BY c.code ASC'
);
$resStmt->execute([$studentId]);
$results = $resStmt->fetchAll();

$totalCredits = 0;
$weightedPoints = 0.0;
foreach ($results as $r) {
    $cr = (int) $r['credit_units'];
    $totalCredits += $cr;
    $weightedPoints += $cr * (float) $r['grade_point'];
}
$gpa = $totalCredits > 0 ? round($weightedPoints / $totalCredits, 2) : 0.00;

// Attendance Percentage
$attStmt = $pdo->prepare(
    "SELECT COUNT(*) AS total_sessions,
            SUM(CASE WHEN status IN ('present', 'late') THEN 1 ELSE 0 END) AS attended
     FROM attendance WHERE student_id = ?"
);
$attStmt->execute([$studentId]);
$att = $attStmt->fetch();
$attPct = ((int) ($att['total_sessions'] ?? 0)) > 0
    ? round(((int) $att['attended'] / (int) $att['total_sessions']) * 100, 1)
    : 100.0;

$unreadNotifs = NotificationService::unreadCount($pdo, (int) $user['id']);

// Announcements relevant to this student
$annStmt = $pdo->prepare(
    "SELECT DISTINCT a.*, u.full_name AS author_name, c.code AS course_code
     FROM announcements a
     INNER JOIN users u ON u.id = a.author_id
     LEFT JOIN courses c ON c.id = a.course_id
     LEFT JOIN enrolments e ON e.course_id = a.course_id AND e.student_id = ? AND e.status = 'enrolled'
     WHERE (a.target_role IN ('all', 'student') AND (a.department_id IS NULL OR a.department_id = ?) AND (a.course_id IS NULL OR e.id IS NOT NULL))
     ORDER BY a.is_pinned DESC, a.id DESC LIMIT 4"
);
$annStmt->execute([$studentId, (int) $user['department_id']]);
$announcements = $annStmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Student Dashboard';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
            <div>
                <h1 class="h3 fw-bold mb-1">Welcome, <?= e($user['full_name']) ?></h1>
                <p class="text-muted small mb-0">
                    Student ID: <span class="font-mono fw-semibold"><?= e($user['identifier_code']) ?></span> &bull;
                    <?= e($user['programme'] ?? '') ?> (Level <?= (int) ($user['level_year'] ?? 100) ?>)
                </p>
            </div>
            <div class="d-flex gap-2">
                <a href="<?= e(appUrl('/student/courses.php')) ?>" class="btn btn-outline-primary btn-sm">
                    <i class="bi bi-plus-circle me-1"></i> Course Registration
                </a>
                <a href="<?= e(appUrl('/profile.php')) ?>" class="btn btn-primary btn-sm">
                    <i class="bi bi-fingerprint me-1"></i> Profile &amp; Passkeys
                </a>
            </div>
        </div>

        <!-- KPI Row -->
        <div class="row g-3 mb-4">
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Registered Courses</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= count($enrolledCourses) ?></div>
                        </div>
                        <div class="stat-icon bg-primary bg-opacity-10 text-primary"><i class="bi bi-book"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Cumulative GPA</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= number_format($gpa, 2) ?></div>
                        </div>
                        <div class="stat-icon bg-success bg-opacity-10 text-success"><i class="bi bi-award"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Attendance Rate</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= $attPct ?>%</div>
                        </div>
                        <div class="stat-icon bg-warning bg-opacity-10 text-warning"><i class="bi bi-calendar2-check"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Unread Alerts</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= $unreadNotifs ?></div>
                        </div>
                        <div class="stat-icon bg-info bg-opacity-10 text-info"><i class="bi bi-bell"></i></div>
                    </div>
                </div>
            </div>
        </div>

        <div class="row g-4">
            <div class="col-lg-7">
                <div class="scms-card p-4 mb-4">
                    <h6 class="fw-bold mb-3"><i class="bi bi-graph-up text-primary me-2"></i>Academic Performance by Course</h6>
                    <canvas id="studentScoreChart" height="145"></canvas>
                </div>

                <div class="scms-card p-4">
                    <h6 class="fw-bold mb-3">Personal &amp; Academic Profile</h6>
                    <div class="row g-2 small">
                        <div class="col-sm-6"><strong>Full Name:</strong> <?= e($user['full_name']) ?></div>
                        <div class="col-sm-6"><strong>Email:</strong> <?= e($user['email']) ?></div>
                        <div class="col-sm-6"><strong>Phone:</strong> <?= e($user['phone']) ?></div>
                        <div class="col-sm-6"><strong>Department:</strong> <?= e($user['department_name'] ?? 'N/A') ?></div>
                        <div class="col-sm-6"><strong>Programme:</strong> <?= e($user['programme'] ?? 'N/A') ?></div>
                        <div class="col-sm-6"><strong>Academic Status:</strong> <span class="badge bg-success-subtle text-success"><?= e($user['academic_status'] ?? 'Good Standing') ?></span></div>
                    </div>
                </div>
            </div>

            <div class="col-lg-5">
                <div class="scms-card p-4 h-100">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <h6 class="fw-bold mb-0"><i class="bi bi-megaphone text-warning me-2"></i>Campus &amp; Course Notices</h6>
                        <a href="<?= e(appUrl('/student/announcements.php')) ?>" class="btn btn-outline-secondary btn-sm">View All</a>
                    </div>
                    <?php if (empty($announcements)): ?>
                        <p class="text-muted small">No announcements yet.</p>
                    <?php else: ?>
                        <div class="d-flex flex-column gap-3">
                            <?php foreach ($announcements as $ann): ?>
                                <div class="p-3 rounded border bg-light">
                                    <div class="d-flex justify-content-between">
                                        <strong class="small"><?= e($ann['title']) ?></strong>
                                        <?php if ($ann['course_code']): ?><span class="badge bg-primary"><?= e($ann['course_code']) ?></span><?php endif; ?>
                                    </div>
                                    <p class="small text-muted mb-1 mt-1"><?= e(mb_strimwidth($ann['content'], 0, 120, '...')) ?></p>
                                    <small class="text-muted" style="font-size: 0.72rem;"><?= e($ann['author_name']) ?> &bull; <?= e(date('M d, Y', strtotime($ann['created_at']))) ?></small>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </main>
</div>
<?php
$resLabels = json_encode(array_column($results, 'course_code'));
$resTotals = json_encode(array_map('floatval', array_column($results, 'total_score')));
$extraScripts = <<<HTML
<script>
document.addEventListener('DOMContentLoaded', () => {
    const labels = {$resLabels};
    new Chart(document.getElementById('studentScoreChart'), {
        type: 'bar',
        data: {
            labels: labels.length ? labels : ['No Published Grades Yet'],
            datasets: [{
                label: 'Total Score (%)',
                data: {$resTotals}.length ? {$resTotals} : [0],
                backgroundColor: '#059669',
                borderRadius: 6
            }]
        },
        options: { responsive: true, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, max: 100 } } }
    });
});
</script>
HTML;
include __DIR__ . '/../includes/footer.php';
