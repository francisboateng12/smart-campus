<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;

$user = Auth::requireRole('student');
$pdo = Database::connection();
$studentId = (int) ($user['student_profile_id'] ?? 0);

$summaryStmt = $pdo->prepare(
    "SELECT c.code, c.title,
            COUNT(a.id) AS total_sessions,
            SUM(CASE WHEN a.status IN ('present', 'late') THEN 1 ELSE 0 END) AS attended
     FROM enrolments e
     INNER JOIN courses c ON c.id = e.course_id
     LEFT JOIN attendance a ON a.course_id = c.id AND a.student_id = e.student_id
     WHERE e.student_id = ? AND e.status = 'enrolled'
     GROUP BY c.id, c.code, c.title
     ORDER BY c.code ASC"
);
$summaryStmt->execute([$studentId]);
$summary = $summaryStmt->fetchAll();

$logsStmt = $pdo->prepare(
    'SELECT a.*, c.code AS course_code, c.title AS course_title
     FROM attendance a
     INNER JOIN courses c ON c.id = a.course_id
     WHERE a.student_id = ?
     ORDER BY a.session_date DESC, a.id DESC'
);
$logsStmt->execute([$studentId]);
$logs = $logsStmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'My Attendance';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <h1 class="h3 fw-bold mb-1">Attendance Summary &amp; Log</h1>
        <p class="text-muted small mb-4">Track your class attendance percentage across enrolled courses.</p>

        <div class="row g-3 mb-4">
            <?php foreach ($summary as $sum): ?>
                <?php
                $tot = (int) $sum['total_sessions'];
                $att = (int) $sum['attended'];
                $pct = $tot > 0 ? round(($att / $tot) * 100, 1) : 100.0;
                ?>
                <div class="col-md-4">
                    <div class="scms-card p-3">
                        <div class="d-flex justify-content-between align-items-center mb-1">
                            <span class="font-mono fw-bold text-primary"><?= e($sum['code']) ?></span>
                            <span class="badge <?= $pct >= 75 ? 'bg-success' : 'bg-danger' ?>"><?= $pct ?>%</span>
                        </div>
                        <div class="small fw-semibold text-truncate mb-2"><?= e($sum['title']) ?></div>
                        <div class="progress" style="height: 7px;">
                            <div class="progress-bar <?= $pct >= 75 ? 'bg-success' : 'bg-danger' ?>" style="width: <?= $pct ?>%"></div>
                        </div>
                        <small class="text-muted mt-1 d-block" style="font-size: 0.74rem;"><?= $att ?> of <?= $tot ?> recorded sessions</small>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>

        <div class="scms-card p-4">
            <h5 class="fw-bold mb-3">Session-by-Session History</h5>
            <?php if (empty($logs)): ?>
                <div class="alert alert-info small mb-0">No attendance sessions have been recorded yet.</div>
            <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Date</th>
                                <th>Course</th>
                                <th>Topic</th>
                                <th>Status</th>
                                <th>Remarks</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($logs as $l): ?>
                                <?php
                                $b = match ($l['status']) {
                                    'present' => 'bg-success',
                                    'late' => 'bg-warning text-dark',
                                    'excused' => 'bg-info text-dark',
                                    default => 'bg-danger',
                                };
                                ?>
                                <tr>
                                    <td class="small"><?= e($l['session_date']) ?></td>
                                    <td class="font-mono fw-semibold text-primary"><?= e($l['course_code']) ?></td>
                                    <td class="small"><?= e($l['session_topic'] ?: 'General Lecture') ?></td>
                                    <td><span class="badge <?= $b ?> text-uppercase"><?= e($l['status']) ?></span></td>
                                    <td class="small text-muted"><?= e($l['remarks'] ?: '-') ?></td>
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
