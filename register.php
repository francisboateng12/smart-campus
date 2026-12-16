<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\PasswordHasher;
use SCMS\Security\RateLimiter;
use SCMS\Security\Session;
use SCMS\Security\Validator;
use SCMS\Services\NotificationService;

Session::start();
if (Auth::check()) {
    redirect(Auth::dashboardPathForRole(Auth::user()['role']));
}

$pdo = Database::connection();
$departments = $pdo->query('SELECT id, code, name FROM departments ORDER BY name ASC')->fetchAll();

$errors = [];
$old = [
    'role' => 'student',
    'full_name' => '',
    'email' => '',
    'phone' => '',
    'identifier_code' => '',
    'department_id' => '',
    'programme' => '',
    'level_year' => '100',
    'lecturer_title' => 'Lecturer',
    'specialization' => '',
];

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();

    $rate = RateLimiter::check($pdo, 'register:' . clientIp(), 10, 900, 900);
    if (!$rate['allowed']) {
        $errors[] = 'Too many registration attempts from your IP. Please try again later.';
    }

    $role = ($_POST['role'] ?? 'student') === 'lecturer' ? 'lecturer' : 'student';
    $fullName = Validator::cleanString($_POST['full_name'] ?? '', 150);
    $email = strtolower(Validator::cleanString($_POST['email'] ?? '', 191));
    $phone = Validator::cleanString($_POST['phone'] ?? '', 30);
    $identifierCode = strtoupper(Validator::cleanString($_POST['identifier_code'] ?? '', 50));
    $departmentId = (int) ($_POST['department_id'] ?? 0);
    $programme = Validator::cleanString($_POST['programme'] ?? '', 150);
    $levelYear = (int) ($_POST['level_year'] ?? 100);
    $lecturerTitle = Validator::cleanString($_POST['lecturer_title'] ?? 'Lecturer', 50);
    $specialization = Validator::cleanString($_POST['specialization'] ?? '', 150);
    $password = (string) ($_POST['password'] ?? '');
    $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

    $old = [
        'role' => $role,
        'full_name' => $fullName,
        'email' => $email,
        'phone' => $phone,
        'identifier_code' => $identifierCode,
        'department_id' => (string) $departmentId,
        'programme' => $programme,
        'level_year' => (string) $levelYear,
        'lecturer_title' => $lecturerTitle,
        'specialization' => $specialization,
    ];

    if (mb_strlen($fullName) < 3) {
        $errors[] = 'Full name must be at least 3 characters.';
    }
    if (!Validator::isValidEmail($email)) {
        $errors[] = 'Please provide a valid institutional or personal email address.';
    }
    if (!Validator::isValidPhone($phone)) {
        $errors[] = 'Please provide a valid phone number.';
    }
    if (!Validator::isValidIdentifierCode($identifierCode)) {
        $errors[] = $role === 'student'
            ? 'Student ID must be 3-40 alphanumeric characters (e.g. STU-2026-001).'
            : 'Lecturer ID must be 3-40 alphanumeric characters (e.g. LEC-2026-001).';
    }
    if ($departmentId <= 0) {
        $errors[] = 'Please select your academic department.';
    } else {
        $dCheck = $pdo->prepare('SELECT id FROM departments WHERE id = ? LIMIT 1');
        $dCheck->execute([$departmentId]);
        if (!$dCheck->fetchColumn()) {
            $errors[] = 'Selected department does not exist.';
        }
    }
    if (mb_strlen($programme) < 2) {
        $errors[] = 'Please enter your academic programme (e.g. BSc. Computer Science).';
    }
    foreach (Validator::passwordErrors($password) as $pwErr) {
        $errors[] = $pwErr;
    }
    if ($password !== $confirmPassword) {
        $errors[] = 'Password and confirmation password do not match.';
    }

    if (empty($errors)) {
        $dupCheck = $pdo->prepare('SELECT id FROM users WHERE email = ? OR identifier_code = ? LIMIT 1');
        $dupCheck->execute([$email, $identifierCode]);
        if ($dupCheck->fetchColumn()) {
            $errors[] = 'An account with this email address or Student/Lecturer ID already exists.';
        }
    }

    if (empty($errors)) {
        $pdo->beginTransaction();
        try {
            $insUser = $pdo->prepare(
                "INSERT INTO users (role, full_name, email, phone, identifier_code, department_id, programme, status)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'active')"
            );
            $insUser->execute([$role, $fullName, $email, $phone, $identifierCode, $departmentId, $programme]);
            $userId = (int) $pdo->lastInsertId();

            $cred = PasswordHasher::createCredential($password);
            $insCred = $pdo->prepare(
                'INSERT INTO password_credentials (user_id, algorithm, salt, password_hash, pepper_version, hash_params)
                 VALUES (?, ?, ?, ?, ?, ?)'
            );
            $insCred->execute([
                $userId,
                $cred['algorithm'],
                $cred['salt'],
                $cred['password_hash'],
                $cred['pepper_version'],
                $cred['hash_params'],
            ]);

            if ($role === 'student') {
                $validLevel = in_array($levelYear, [100, 200, 300, 400, 500, 600], true) ? $levelYear : 100;
                $pdo->prepare(
                    'INSERT INTO students (user_id, student_number, department_id, programme, level_year, admission_year)
                     VALUES (?, ?, ?, ?, ?, ?)'
                )->execute([$userId, $identifierCode, $departmentId, $programme, $validLevel, (int) date('Y')]);
            } else {
                $pdo->prepare(
                    'INSERT INTO lecturers (user_id, staff_number, department_id, title, specialization)
                     VALUES (?, ?, ?, ?, ?)'
                )->execute([$userId, $identifierCode, $departmentId, $lecturerTitle ?: 'Lecturer', $specialization ?: $programme]);
            }

            AuditLogger::logAudit(
                $pdo,
                $userId,
                $role,
                'user.registered',
                'user',
                (string) $userId,
                "New {$role} account registered ({$email} / {$identifierCode}) with Argon2id + CSPRNG salt + secret pepper.",
                'info'
            );

            $pdo->commit();

            NotificationService::notify(
                $pdo,
                $userId,
                'Welcome to Smart Campus Management System',
                "Your {$role} account ({$identifierCode}) is ready. Sign in using your email, password, and Email 2FA, then register a Fingerprint/Face ID passkey in your profile.",
                'system',
                '/profile.php',
                true
            );

            Session::setFlash('success', 'Registration successful! Your password has been secured with Argon2id, salt, and pepper. Please log in to complete Email 2FA.');
            redirect('/login.php');
        } catch (Throwable $e) {
            $pdo->rollBack();
            error_log('SCMS registration error: ' . $e->getMessage());
            $errors[] = 'Could not complete registration due to a server error. Please try again.';
        }
    }
}

$pageTitle = 'Create Account';
$hideGlobalFlash = true;
include __DIR__ . '/includes/header.php';
?>
<div class="auth-wrapper">
    <div class="auth-card" style="max-width: 680px;">
        <div class="text-center mb-4">
            <span class="scms-brand-badge mx-auto mb-2" style="width: 48px; height: 48px; font-size: 1.25rem;">
                <i class="bi bi-person-plus-fill"></i>
            </span>
            <h1 class="h4 fw-bold mb-1">Create Your Campus Account</h1>
            <p class="text-muted small mb-0">Register as a Student or Lecturer at <?= e(env('UNIVERSITY_NAME', 'Meridian University of Technology')) ?></p>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-danger">
                <ul class="mb-0 ps-3 small">
                    <?php foreach ($errors as $err): ?>
                        <li><?= e($err) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <form method="POST" action="<?= e(appUrl('/register.php')) ?>" novalidate>
            <?= Csrf::field() ?>

            <div class="mb-3">
                <label class="form-label fw-semibold small">Account Role</label>
                <div class="row g-2">
                    <div class="col-6">
                        <input type="radio" class="btn-check" name="role" id="roleStudent" value="student" <?= $old['role'] === 'student' ? 'checked' : '' ?>>
                        <label class="btn btn-outline-primary w-100 py-2" for="roleStudent">
                            <i class="bi bi-backpack me-1"></i> Student
                        </label>
                    </div>
                    <div class="col-6">
                        <input type="radio" class="btn-check" name="role" id="roleLecturer" value="lecturer" <?= $old['role'] === 'lecturer' ? 'checked' : '' ?>>
                        <label class="btn btn-outline-primary w-100 py-2" for="roleLecturer">
                            <i class="bi bi-person-workspace me-1"></i> Lecturer
                        </label>
                    </div>
                </div>
            </div>

            <div class="row g-3">
                <div class="col-md-6">
                    <label class="form-label small fw-semibold" for="full_name">Full Name</label>
                    <input type="text" class="form-control" id="full_name" name="full_name" value="<?= e($old['full_name']) ?>" placeholder="e.g. Ama Serwaa Mensah" required>
                </div>
                <div class="col-md-6">
                    <label class="form-label small fw-semibold" for="email">Email Address</label>
                    <input type="email" class="form-control" id="email" name="email" value="<?= e($old['email']) ?>" placeholder="you@university.edu" required>
                </div>
                <div class="col-md-6">
                    <label class="form-label small fw-semibold" for="phone">Phone Number</label>
                    <input type="tel" class="form-control" id="phone" name="phone" value="<?= e($old['phone']) ?>" placeholder="+233 24 000 0000" required>
                </div>
                <div class="col-md-6">
                    <label class="form-label small fw-semibold" for="identifier_code" id="idCodeLabel">Student ID / Lecturer ID</label>
                    <input type="text" class="form-control font-mono" id="identifier_code" name="identifier_code" value="<?= e($old['identifier_code']) ?>" placeholder="e.g. STU-2026-101" required>
                </div>
                <div class="col-md-6">
                    <label class="form-label small fw-semibold" for="department_id">Department</label>
                    <select class="form-select" id="department_id" name="department_id" required>
                        <option value="">-- Select Department --</option>
                        <?php foreach ($departments as $dept): ?>
                            <option value="<?= (int) $dept['id'] ?>" <?= (string) $dept['id'] === $old['department_id'] ? 'selected' : '' ?>>
                                <?= e($dept['code'] . ' - ' . $dept['name']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-6">
                    <label class="form-label small fw-semibold" for="programme">Programme</label>
                    <input type="text" class="form-control" id="programme" name="programme" value="<?= e($old['programme']) ?>" placeholder="e.g. BSc. Computer Science" required>
                </div>

                <div class="col-md-6 student-only-field">
                    <label class="form-label small fw-semibold" for="level_year">Academic Level</label>
                    <select class="form-select" id="level_year" name="level_year">
                        <?php foreach ([100, 200, 300, 400] as $lvl): ?>
                            <option value="<?= $lvl ?>" <?= (string) $lvl === $old['level_year'] ? 'selected' : '' ?>>Level <?= $lvl ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-6 lecturer-only-field d-none">
                    <label class="form-label small fw-semibold" for="lecturer_title">Academic Title</label>
                    <select class="form-select" id="lecturer_title" name="lecturer_title">
                        <?php foreach (['Lecturer', 'Senior Lecturer', 'Associate Professor', 'Professor', 'Teaching Fellow'] as $t): ?>
                            <option value="<?= e($t) ?>" <?= $t === $old['lecturer_title'] ? 'selected' : '' ?>><?= e($t) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-6 lecturer-only-field d-none">
                    <label class="form-label small fw-semibold" for="specialization">Specialization</label>
                    <input type="text" class="form-control" id="specialization" name="specialization" value="<?= e($old['specialization']) ?>" placeholder="e.g. Cybersecurity & AI">
                </div>

                <div class="col-md-6">
                    <label class="form-label small fw-semibold" for="password">Password</label>
                    <input type="password" class="form-control" id="password" name="password" data-password-strength required>
                    <div class="progress mt-2" style="height: 6px;">
                        <div class="progress-bar" id="pwStrengthBar" style="width: 0%;"></div>
                    </div>
                    <small class="text-muted" id="pwStrengthLabel" style="font-size: 0.74rem;">Min 8 chars: upper, lower, digit, symbol</small>
                </div>
                <div class="col-md-6">
                    <label class="form-label small fw-semibold" for="confirm_password">Confirm Password</label>
                    <input type="password" class="form-control" id="confirm_password" name="confirm_password" required>
                </div>
            </div>

            <div class="alert alert-light border small text-muted mt-3 mb-3 py-2">
                <i class="bi bi-shield-check text-success me-1"></i>
                Protected with unique per-user CSPRNG Salt, secret server Pepper, Argon2id hashing, and Email 2FA.
            </div>

            <button type="submit" class="btn btn-primary w-100 py-2 fw-semibold">
                <i class="bi bi-check2-circle me-1"></i> Create Secure Account
            </button>
        </form>

        <div class="text-center mt-3 small">
            Already have an account? <a href="<?= e(appUrl('/login.php')) ?>" class="fw-semibold text-decoration-none">Sign in here</a>
        </div>
    </div>
</div>
<?php
$extraScripts = <<<'JS'
<script>
document.addEventListener('DOMContentLoaded', () => {
    const syncRoleFields = () => {
        const isLecturer = document.getElementById('roleLecturer').checked;
        document.querySelectorAll('.student-only-field').forEach(el => el.classList.toggle('d-none', isLecturer));
        document.querySelectorAll('.lecturer-only-field').forEach(el => el.classList.toggle('d-none', !isLecturer));
        document.getElementById('idCodeLabel').textContent = isLecturer ? 'Lecturer ID' : 'Student ID';
        document.getElementById('identifier_code').placeholder = isLecturer ? 'e.g. LEC-2026-101' : 'e.g. STU-2026-101';
    };
    document.getElementById('roleStudent').addEventListener('change', syncRoleFields);
    document.getElementById('roleLecturer').addEventListener('change', syncRoleFields);
    syncRoleFields();
});
</script>
JS;
include __DIR__ . '/includes/footer.php';
