<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;

$user = Auth::requireRole('student');
$pdo = Database::connection();
$studentId = (int) ($user['student_profile_id'] ?? 0);

$stmt = $pdo->prepare(
    'SELECT r.*, c.code AS course_code, c.title AS course_title, c.credit_units
     FROM results r
     INNER JOIN courses c ON c.id = r.course_id
     WHERE r.student_id = ?
     ORDER BY r.academic_year DESC, r.semester ASC, c.code ASC'
);
$stmt->execute([$studentId]);
$results = $stmt->fetchAll();

$totalCredits = 0;
$weighted = 0.0;
foreach ($results as $r) {
    $cr = (int) $r['credit_units'];
    $totalCredits += $cr;
    $weighted += $cr * (float) $r['grade_point'];
}
$gpa = $totalCredits > 0 ? round($weighted / $totalCredits, 2) : 0.00;

$useDashboardLayout = true;
$pageTitle = 'Examination Results';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <div class="d-flex justify-content-between align-items-center mb-4">
            <div>
                <h1 class="h3 fw-bold mb-1">Examination Results &amp; Transcript</h1>
                <p class="text-muted small mb-0">Official continuous assessment and final examination grades.</p>
            </div>
            <button type="button" class="btn btn-outline-dark btn-sm" onclick="window.print()">
                <i class="bi bi-printer me-1"></i> Print Grade Report
            </button>
        </div>

        <div class="row g-3 mb-4">
            <div class="col-md-4">
                <div class="stat-card">
                    <div class="text-muted small fw-semibold">Cumulative GPA (4.0 Scale)</div>
                    <div class="h2 fw-bold text-primary mb-0 mt-1"><?= number_format($gpa, 2) ?></div>
                </div>
            </div>
            <div class="col-md-4">
                <div class="stat-card">
                    <div class="text-muted small fw-semibold">Graded Courses</div>
                    <div class="h2 fw-bold mb-0 mt-1"><?= count($results) ?></div>
                </div>
            </div>
            <div class="col-md-4">
                <div class="stat-card">
                    <div class="text-muted small fw-semibold">Total Credit Units</div>
                    <div class="h2 fw-bold mb-0 mt-1"><?= $totalCredits ?></div>
                </div>
            </div>
        </div>

        <div class="scms-card p-4">
            <?php if (empty($results)): ?>
                <div class="alert alert-info small mb-0">No examination results have been published for your courses yet.</div>
            <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Course</th>
                                <th>Term</th>
                                <th>Credits</th>
                                <th>CA (40)</th>
                                <th>Exam (60)</th>
                                <th>Total</th>
                                <th>Grade</th>
                                <th>GP</th>
                                <th>Remarks</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($results as $r): ?>
                                <tr>
                                    <td>
                                        <span class="font-mono fw-bold text-primary"><?= e($r['course_code']) ?></span>
                                        <div class="small"><?= e($r['course_title']) ?></div>
                                    </td>
                                    <td class="small"><?= e($r['semester'] . ' ' . $r['academic_year']) ?></td>
                                    <td><?= (int)$r['credit_units'] ?></td>
                                    <td><?= e((string)$r['ca_score']) ?></td>
                                    <td><?= e((string)$r['exam_score']) ?></td>
                                    <td class="fw-bold"><?= e((string)$r['total_score']) ?>%</td>
                                    <td><span class="badge bg-primary"><?= e($r['grade']) ?></span></td>
                                    <td><?= e((string)$r['grade_point']) ?></td>
                                    <td class="small text-muted"><?= e($r['remarks'] ?? '') ?></td>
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
