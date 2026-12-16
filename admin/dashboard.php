<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;

$user = Auth::requireRole('admin');
$pdo = Database::connection();

$stats = [
    'students' => (int) $pdo->query("SELECT COUNT(*) FROM users WHERE role = 'student'")->fetchColumn(),
    'lecturers' => (int) $pdo->query("SELECT COUNT(*) FROM users WHERE role = 'lecturer'")->fetchColumn(),
    'departments' => (int) $pdo->query('SELECT COUNT(*) FROM departments')->fetchColumn(),
    'courses' => (int) $pdo->query('SELECT COUNT(*) FROM courses')->fetchColumn(),
    'enrolments' => (int) $pdo->query("SELECT COUNT(*) FROM enrolments WHERE status = 'enrolled'")->fetchColumn(),
    'failed_24h' => (int) $pdo->query("SELECT COUNT(*) FROM login_history WHERE status <> 'success' AND created_at >= (UTC_TIMESTAMP() - INTERVAL 24 HOUR)")->fetchColumn(),
    'suspicious_24h' => (int) $pdo->query("SELECT COUNT(*) FROM login_history WHERE is_suspicious = 1 AND created_at >= (UTC_TIMESTAMP() - INTERVAL 24 HOUR)")->fetchColumn(),
    'passkeys' => (int) $pdo->query('SELECT COUNT(*) FROM webauthn_credentials')->fetchColumn(),
];

// Department breakdown for Chart.js
$deptRows = $pdo->query(
    "SELECT d.code, d.name,
            COUNT(DISTINCT s.id) AS student_count,
            COUNT(DISTINCT c.id) AS course_count
     FROM departments d
     LEFT JOIN students s ON s.department_id = d.id
     LEFT JOIN courses c ON c.department_id = d.id
     GROUP BY d.id, d.code, d.name
     ORDER BY d.name ASC"
)->fetchAll();

// Login activity last 7 days for Chart.js
$loginTrendRows = $pdo->query(
    "SELECT DATE(created_at) AS day_label,
            SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) AS ok_count,
            SUM(CASE WHEN status <> 'success' THEN 1 ELSE 0 END) AS fail_count
     FROM login_history
     WHERE created_at >= (UTC_DATE() - INTERVAL 6 DAY)
     GROUP BY DATE(created_at)
     ORDER BY day_label ASC"
)->fetchAll();

$recentAudits = $pdo->query(
    'SELECT a.*, u.full_name, u.email
     FROM audit_logs a
     LEFT JOIN users u ON u.id = a.actor_user_id
     ORDER BY a.id DESC LIMIT 8'
)->fetchAll();

$recentAnnouncements = $pdo->query(
    'SELECT an.*, u.full_name AS author_name
     FROM announcements an
     INNER JOIN users u ON u.id = an.author_id
     ORDER BY an.is_pinned DESC, an.id DESC LIMIT 4'
)->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Administrator Dashboard';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
            <div>
                <h1 class="h3 fw-bold mb-1">Administrator Command Center</h1>
                <p class="text-muted small mb-0">Campus-wide academics, user governance, and cryptographic security monitoring.</p>
            </div>
            <div class="d-flex gap-2">
                <a href="<?= e(appUrl('/admin/security.php')) ?>" class="btn btn-dark btn-sm">
                    <i class="bi bi-shield-lock me-1"></i> Security &amp; Password Audit
                </a>
                <a href="<?= e(appUrl('/admin/announcements.php')) ?>" class="btn btn-primary btn-sm">
                    <i class="bi bi-megaphone me-1"></i> New Announcement
                </a>
            </div>
        </div>

        <!-- KPI Row -->
        <div class="row g-3 mb-4">
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Registered Students</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= $stats['students'] ?></div>
                        </div>
                        <div class="stat-icon bg-primary bg-opacity-10 text-primary"><i class="bi bi-mortarboard-fill"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Lecturers &amp; Faculty</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= $stats['lecturers'] ?></div>
                        </div>
                        <div class="stat-icon bg-success bg-opacity-10 text-success"><i class="bi bi-person-workspace"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Departments &amp; Courses</div>
                            <div class="h2 fw-bold mb-0 mt-1"><?= $stats['departments'] ?> <span class="fs-6 text-muted fw-normal">/ <?= $stats['courses'] ?></span></div>
                        </div>
                        <div class="stat-icon bg-warning bg-opacity-10 text-warning"><i class="bi bi-building"></i></div>
                    </div>
                </div>
            </div>
            <div class="col-6 col-xl-3">
                <div class="stat-card">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <div class="text-muted small fw-semibold">Failed Logins (24h)</div>
                            <div class="h2 fw-bold mb-0 mt-1 <?= $stats['failed_24h'] > 0 ? 'text-danger' : '' ?>"><?= $stats['failed_24h'] ?></div>
                            <small class="text-muted" style="font-size: 0.72rem;"><?= $stats['passkeys'] ?> active passkeys</small>
                        </div>
                        <div class="stat-icon bg-danger bg-opacity-10 text-danger"><i class="bi bi-shield-exclamation"></i></div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Charts Row -->
        <div class="row g-4 mb-4">
            <div class="col-lg-7">
                <div class="scms-card p-4 h-100">
                    <h6 class="fw-bold mb-3"><i class="bi bi-bar-chart-line text-primary me-2"></i>Departments: Students &amp; Courses</h6>
                    <canvas id="deptChart" height="145"></canvas>
                </div>
            </div>
            <div class="col-lg-5">
                <div class="scms-card p-4 h-100">
                    <h6 class="fw-bold mb-3"><i class="bi bi-activity text-danger me-2"></i>Authentication Telemetry (7 Days)</h6>
                    <canvas id="authChart" height="145"></canvas>
                </div>
            </div>
        </div>

        <!-- Bottom Grid: Recent Audit Logs + Announcements -->
        <div class="row g-4">
            <div class="col-lg-7">
                <div class="scms-card p-4 h-100">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <h6 class="fw-bold mb-0"><i class="bi bi-journal-check text-primary me-2"></i>Recent Security &amp; Audit Events</h6>
                        <a href="<?= e(appUrl('/admin/security.php')) ?>" class="btn btn-outline-secondary btn-sm">View All</a>
                    </div>
                    <div class="table-responsive">
                        <table class="table table-sm align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>Severity</th>
                                    <th>Action</th>
                                    <th>Actor</th>
                                    <th>Time (UTC)</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($recentAudits as $log): ?>
                                    <?php
                                    $sevBadge = match ($log['severity']) {
                                        'critical' => 'bg-danger',
                                        'warning' => 'bg-warning text-dark',
                                        default => 'bg-info text-dark',
                                    };
                                    ?>
                                    <tr>
                                        <td><span class="badge <?= $sevBadge ?>"><?= e(strtoupper($log['severity'])) ?></span></td>
                                        <td>
                                            <div class="fw-semibold small font-mono"><?= e($log['action']) ?></div>
                                            <div class="text-muted" style="font-size: 0.74rem;"><?= e($log['description']) ?></div>
                                        </td>
                                        <td class="small"><?= e($log['email'] ?? $log['actor_role']) ?></td>
                                        <td class="small text-muted text-nowrap"><?= e(date('M d H:i', strtotime($log['created_at']))) ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <div class="col-lg-5">
                <div class="scms-card p-4 h-100">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <h6 class="fw-bold mb-0"><i class="bi bi-megaphone text-warning me-2"></i>Campus Announcements</h6>
                        <a href="<?= e(appUrl('/admin/announcements.php')) ?>" class="btn btn-outline-secondary btn-sm">Manage</a>
                    </div>
                    <?php if (empty($recentAnnouncements)): ?>
                        <p class="text-muted small">No announcements posted yet.</p>
                    <?php else: ?>
                        <div class="d-flex flex-column gap-3">
                            <?php foreach ($recentAnnouncements as $ann): ?>
                                <div class="p-3 rounded border bg-light">
                                    <div class="d-flex justify-content-between align-items-start gap-2">
                                        <strong class="small"><?= e($ann['title']) ?></strong>
                                        <span class="badge bg-secondary-subtle text-secondary"><?= e($ann['target_role']) ?></span>
                                    </div>
                                    <p class="small text-muted mb-1 mt-1"><?= e(mb_strimwidth($ann['content'], 0, 120, '...')) ?></p>
                                    <small class="text-muted" style="font-size: 0.72rem;">By <?= e($ann['author_name']) ?> &bull; <?= e(date('M d, Y', strtotime($ann['created_at']))) ?></small>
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
$deptLabelsJson = json_encode(array_column($deptRows, 'code'));
$deptStudentsJson = json_encode(array_map('intval', array_column($deptRows, 'student_count')));
$deptCoursesJson = json_encode(array_map('intval', array_column($deptRows, 'course_count')));
$authLabelsJson = json_encode(array_column($loginTrendRows, 'day_label'));
$authOkJson = json_encode(array_map('intval', array_column($loginTrendRows, 'ok_count')));
$authFailJson = json_encode(array_map('intval', array_column($loginTrendRows, 'fail_count')));

$extraScripts = <<<HTML
<script>
document.addEventListener('DOMContentLoaded', () => {
    new Chart(document.getElementById('deptChart'), {
        type: 'bar',
        data: {
            labels: {$deptLabelsJson},
            datasets: [
                { label: 'Students', data: {$deptStudentsJson}, backgroundColor: '#2563eb', borderRadius: 6 },
                { label: 'Courses', data: {$deptCoursesJson}, backgroundColor: '#f59e0b', borderRadius: 6 }
            ]
        },
        options: { responsive: true, plugins: { legend: { position: 'bottom' } }, scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
    });

    const authLabels = {$authLabelsJson};
    new Chart(document.getElementById('authChart'), {
        type: 'line',
        data: {
            labels: authLabels.length ? authLabels : ['Today'],
            datasets: [
                { label: 'Successful', data: {$authOkJson}.length ? {$authOkJson} : [0], borderColor: '#059669', backgroundColor: 'rgba(5,150,105,0.12)', fill: true, tension: 0.3 },
                { label: 'Failed / Blocked', data: {$authFailJson}.length ? {$authFailJson} : [0], borderColor: '#dc2626', backgroundColor: 'rgba(220,38,38,0.12)', fill: true, tension: 0.3 }
            ]
        },
        options: { responsive: true, plugins: { legend: { position: 'bottom' } }, scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
    });
});
</script>
HTML;
include __DIR__ . '/../includes/footer.php';
