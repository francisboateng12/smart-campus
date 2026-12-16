<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\Auth;

$currentUser = Auth::user();
$pdo = Database::connection();

$stats = [
    'departments' => (int) $pdo->query('SELECT COUNT(*) FROM departments')->fetchColumn(),
    'courses' => (int) $pdo->query('SELECT COUNT(*) FROM courses')->fetchColumn(),
    'students' => (int) $pdo->query("SELECT COUNT(*) FROM users WHERE role = 'student'")->fetchColumn(),
    'lecturers' => (int) $pdo->query("SELECT COUNT(*) FROM users WHERE role = 'lecturer'")->fetchColumn(),
];

$departments = $pdo->query('SELECT code, name, faculty, head_of_department FROM departments ORDER BY name ASC LIMIT 6')->fetchAll();
$announcements = $pdo->query(
    "SELECT a.title, a.content, a.priority, a.created_at, u.full_name AS author_name
     FROM announcements a
     INNER JOIN users u ON u.id = a.author_id
     WHERE a.target_role = 'all'
     ORDER BY a.is_pinned DESC, a.id DESC LIMIT 3"
)->fetchAll();

$pageTitle = 'Smart Campus Management System';
include __DIR__ . '/includes/header.php';
?>
<!-- Hero Section -->
<section class="scms-hero py-5">
    <div class="container py-4 py-lg-5">
        <div class="row align-items-center g-5">
            <div class="col-lg-7">
                <span class="badge bg-warning text-dark fw-semibold px-3 py-2 rounded-pill mb-3">
                    <i class="bi bi-shield-check me-1"></i> <?= e(env('UNIVERSITY_NAME', 'Meridian University of Technology')) ?>
                </span>
                <h1 class="display-5 fw-bold mb-3">
                    Smart Campus Management System
                </h1>
                <p class="lead text-white-50 mb-4">
                    A unified, zero-trust academic portal connecting Students, Lecturers, and University Administration — secured with Argon2id + Salt + Pepper, Email 2FA, and FIDO2 WebAuthn Biometrics.
                </p>
                <div class="d-flex flex-wrap gap-3">
                    <?php if ($currentUser): ?>
                        <a href="<?= e(appUrl(Auth::dashboardPathForRole($currentUser['role']))) ?>" class="btn btn-warning btn-lg fw-semibold px-4">
                            <i class="bi bi-speedometer2 me-2"></i>Go to My Dashboard
                        </a>
                    <?php else: ?>
                        <a href="<?= e(appUrl('/login.php')) ?>" class="btn btn-warning btn-lg fw-semibold px-4">
                            <i class="bi bi-box-arrow-in-right me-2"></i>Portal Sign In
                        </a>
                        <a href="<?= e(appUrl('/register.php')) ?>" class="btn btn-outline-light btn-lg px-4">
                            <i class="bi bi-person-plus me-2"></i>Create Account
                        </a>
                    <?php endif; ?>
                </div>
            </div>

            <div class="col-lg-5">
                <div class="scms-glass-card p-4">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <span class="fw-semibold"><i class="bi bi-activity text-warning me-2"></i>Live Campus Directory</span>
                        <span class="badge bg-success">MySQL Live</span>
                    </div>
                    <div class="row g-3 text-center">
                        <div class="col-6">
                            <div class="p-3 rounded bg-white bg-opacity-10">
                                <div class="h2 fw-bold mb-0"><?= $stats['departments'] ?></div>
                                <small class="text-white-50">Departments</small>
                            </div>
                        </div>
                        <div class="col-6">
                            <div class="p-3 rounded bg-white bg-opacity-10">
                                <div class="h2 fw-bold mb-0"><?= $stats['courses'] ?></div>
                                <small class="text-white-50">Active Courses</small>
                            </div>
                        </div>
                        <div class="col-6">
                            <div class="p-3 rounded bg-white bg-opacity-10">
                                <div class="h2 fw-bold mb-0"><?= $stats['students'] ?></div>
                                <small class="text-white-50">Registered Students</small>
                            </div>
                        </div>
                        <div class="col-6">
                            <div class="p-3 rounded bg-white bg-opacity-10">
                                <div class="h2 fw-bold mb-0"><?= $stats['lecturers'] ?></div>
                                <small class="text-white-50">Faculty &amp; Lecturers</small>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</section>

<!-- Role Portals -->
<section class="py-5" id="features">
    <div class="container py-3">
        <div class="text-center mb-5">
            <h2 class="fw-bold">Three Role-Based Academic Portals</h2>
            <p class="text-muted">Tailored workflows enforced by server-side Role-Based Access Control (RBAC).</p>
        </div>

        <div class="row g-4">
            <div class="col-md-4">
                <div class="scms-card p-4 h-100">
                    <div class="stat-icon bg-primary bg-opacity-10 text-primary mb-3"><i class="bi bi-mortarboard-fill"></i></div>
                    <h5 class="fw-bold">Student Portal</h5>
                    <p class="text-muted small mb-0">Register for semester courses, download lecture materials, monitor session attendance, check examination results &amp; GPA, and enroll Fingerprint/Face ID passkeys.</p>
                </div>
            </div>
            <div class="col-md-4">
                <div class="scms-card p-4 h-100">
                    <div class="stat-icon bg-success bg-opacity-10 text-success mb-3"><i class="bi bi-person-workspace"></i></div>
                    <h5 class="fw-bold">Lecturer Portal</h5>
                    <p class="text-muted small mb-0">Inspect assigned course rosters, upload encrypted-in-transit study resources, record batch attendance registers, publish exam scores, and notify classes.</p>
                </div>
            </div>
            <div class="col-md-4">
                <div class="scms-card p-4 h-100">
                    <div class="stat-icon bg-warning bg-opacity-10 text-warning mb-3"><i class="bi bi-shield-lock-fill"></i></div>
                    <h5 class="fw-bold">Administrator Center</h5>
                    <p class="text-muted small mb-0">Manage departments, courses, and user accounts, audit password hashing algorithms &amp; hashes (without exposing secrets), and monitor suspicious login activity.</p>
                </div>
            </div>
        </div>
    </div>
</section>

<!-- Security Architecture -->
<section class="py-5 bg-white border-top border-bottom" id="security">
    <div class="container py-3">
        <div class="text-center mb-5">
            <h2 class="fw-bold">Multi-Layered Cybersecurity Architecture</h2>
            <p class="text-muted">Engineered for modern university security standards.</p>
        </div>
        <div class="row g-4">
            <div class="col-md-6 col-lg-3">
                <div class="p-3 border rounded-3 h-100">
                    <h6 class="fw-bold"><i class="bi bi-key text-primary me-2"></i>Salt + Pepper + Argon2id</h6>
                    <p class="small text-muted mb-0">Every password receives a unique 32-byte CSPRNG salt and an environment-isolated secret pepper keyed via HMAC-SHA256 before Argon2id hashing.</p>
                </div>
            </div>
            <div class="col-md-6 col-lg-3">
                <div class="p-3 border rounded-3 h-100">
                    <h6 class="fw-bold"><i class="bi bi-envelope-check text-success me-2"></i>Mandatory Email 2FA</h6>
                    <p class="small text-muted mb-0">Students, lecturers, and the administrator verify time-limited 6-digit SMTP codes with attempt limits and resend cooldown protection.</p>
                </div>
            </div>
            <div class="col-md-6 col-lg-3">
                <div class="p-3 border rounded-3 h-100">
                    <h6 class="fw-bold"><i class="bi bi-fingerprint text-warning me-2"></i>WebAuthn Passkeys</h6>
                    <p class="small text-muted mb-0">Fingerprint, Face ID, and Windows Hello verify locally on your device using FIDO2 asymmetric public keys — zero biometric images stored.</p>
                </div>
            </div>
            <div class="col-md-6 col-lg-3">
                <div class="p-3 border rounded-3 h-100">
                    <h6 class="fw-bold"><i class="bi bi-journal-text text-danger me-2"></i>Rate Limits &amp; Audit Logs</h6>
                    <p class="small text-muted mb-0">CSRF tokens, PDO prepared statements, account lockouts, IP throttling, and immutable security audit trails protect every endpoint.</p>
                </div>
            </div>
        </div>
    </div>
</section>

<!-- Departments & Announcements -->
<section class="py-5" id="announcements">
    <div class="container py-3">
        <div class="row g-4">
            <div class="col-lg-6">
                <h4 class="fw-bold mb-3">Academic Departments</h4>
                <div class="list-group shadow-sm">
                    <?php foreach ($departments as $d): ?>
                        <div class="list-group-item d-flex justify-content-between align-items-center py-3">
                            <div>
                                <span class="badge bg-primary font-mono me-2"><?= e($d['code']) ?></span>
                                <strong><?= e($d['name']) ?></strong>
                                <div class="small text-muted"><?= e($d['faculty']) ?></div>
                            </div>
                            <small class="text-muted"><?= e($d['head_of_department'] ?: '') ?></small>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>

            <div class="col-lg-6">
                <h4 class="fw-bold mb-3">Latest Campus Announcements</h4>
                <?php if (empty($announcements)): ?>
                    <div class="alert alert-light border small">No public announcements at this time.</div>
                <?php else: ?>
                    <div class="d-flex flex-column gap-3">
                        <?php foreach ($announcements as $ann): ?>
                            <div class="scms-card p-3">
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                    <span class="badge bg-warning text-dark"><?= e(strtoupper($ann['priority'])) ?></span>
                                    <small class="text-muted"><?= e(date('M d, Y', strtotime($ann['created_at']))) ?></small>
                                </div>
                                <h6 class="fw-bold mb-1"><?= e($ann['title']) ?></h6>
                                <p class="small text-muted mb-1"><?= e($ann['content']) ?></p>
                                <small class="text-muted">Issued by <?= e($ann['author_name']) ?></small>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</section>

<footer class="bg-dark text-white-50 py-4 mt-4">
    <div class="container d-flex flex-wrap justify-content-between align-items-center small">
        <div>&copy; <?= date('Y') ?> <?= e(env('UNIVERSITY_NAME', 'Meridian University of Technology')) ?> &mdash; Smart Campus Management System (SCMS)</div>
        <div>PHP 8 &bull; MySQL &bull; Bootstrap 5 &bull; Argon2id &bull; WebAuthn FIDO2</div>
    </div>
</footer>
<?php include __DIR__ . '/includes/footer.php'; ?>
