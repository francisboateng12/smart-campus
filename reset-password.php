<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Csrf;
use SCMS\Security\PasswordHasher;
use SCMS\Security\Session;
use SCMS\Security\Validator;
use SCMS\Services\NotificationService;

Session::start();
$pdo = Database::connection();

$email = strtolower(Validator::cleanString($_GET['email'] ?? $_POST['email'] ?? '', 191));
$token = Validator::cleanString($_GET['token'] ?? $_POST['token'] ?? '', 128);
$errors = [];

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();

    $otp = preg_replace('/\s+/', '', (string) ($_POST['otp'] ?? '')) ?? '';
    $newPassword = (string) ($_POST['password'] ?? '');
    $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

    if (!Validator::isValidEmail($email)) {
        $errors[] = 'Please enter your registered email address.';
    }
    if (!preg_match('/^\d{6}$/', $otp)) {
        $errors[] = 'Please enter the 6-digit reset code from your email.';
    }
    foreach (Validator::passwordErrors($newPassword) as $pwErr) {
        $errors[] = $pwErr;
    }
    if ($newPassword !== $confirmPassword) {
        $errors[] = 'Password confirmation does not match.';
    }

    if (empty($errors)) {
        $uStmt = $pdo->prepare('SELECT id, role, email, full_name FROM users WHERE email = ? LIMIT 1');
        $uStmt->execute([$email]);
        $user = $uStmt->fetch();

        if (!$user) {
            $errors[] = 'Invalid reset details or expired code.';
        } else {
            $rStmt = $pdo->prepare(
                'SELECT * FROM password_resets WHERE user_id = ? AND used_at IS NULL ORDER BY id DESC LIMIT 1'
            );
            $rStmt->execute([(int) $user['id']]);
            $resetRow = $rStmt->fetch();

            if (!$resetRow || strtotime((string) $resetRow['expires_at']) < time()) {
                $errors[] = 'Reset code has expired or does not exist. Please request a new one.';
            } elseif ((int) $resetRow['attempts'] >= (int) $resetRow['max_attempts']) {
                $errors[] = 'Maximum reset attempts exceeded. Please request a new code.';
            } elseif ($token !== '' && !hash_equals((string) $resetRow['token_hash'], hash('sha256', $token))) {
                $errors[] = 'Reset token mismatch.';
            } elseif (!password_verify($otp, (string) $resetRow['otp_hash'])) {
                $pdo->prepare('UPDATE password_resets SET attempts = attempts + 1 WHERE id = ?')
                    ->execute([(int) $resetRow['id']]);
                $errors[] = 'Incorrect 6-digit recovery code.';
            } else {
                $pdo->beginTransaction();
                try {
                    $cred = PasswordHasher::createCredential($newPassword);
                    $pdo->prepare(
                        'UPDATE password_credentials
                         SET algorithm = ?, salt = ?, password_hash = ?, pepper_version = ?, hash_params = ?, password_changed_at = UTC_TIMESTAMP()
                         WHERE user_id = ?'
                    )->execute([
                        $cred['algorithm'],
                        $cred['salt'],
                        $cred['password_hash'],
                        $cred['pepper_version'],
                        $cred['hash_params'],
                        (int) $user['id'],
                    ]);

                    $pdo->prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?')
                        ->execute([(int) $user['id']]);
                    $pdo->prepare('UPDATE password_resets SET used_at = UTC_TIMESTAMP() WHERE id = ?')
                        ->execute([(int) $resetRow['id']]);

                    AuditLogger::logLogin($pdo, (int) $user['id'], (string) $user['email'], 'password_reset', 'success');
                    AuditLogger::logAudit(
                        $pdo,
                        (int) $user['id'],
                        (string) $user['role'],
                        'auth.password_reset_completed',
                        'user',
                        (string) $user['id'],
                        'Password reset completed; new CSPRNG salt and Argon2id hash generated.',
                        'warning'
                    );
                    $pdo->commit();

                    NotificationService::notify(
                        $pdo,
                        (int) $user['id'],
                        'Password Changed Successfully',
                        'Your SCMS password was recently reset. If this was not you, contact Campus Security immediately.',
                        'security',
                        '/profile.php',
                        true
                    );

                    Session::setFlash('success', 'Your password has been reset with a fresh cryptographic salt and Argon2id hash. Please sign in.');
                    redirect('/login.php');
                } catch (Throwable $e) {
                    $pdo->rollBack();
                    $errors[] = 'Failed to update password.';
                }
            }
        }
    }
}

$pageTitle = 'Complete Password Reset';
include __DIR__ . '/includes/header.php';
?>
<div class="auth-wrapper">
    <div class="auth-card">
        <div class="text-center mb-4">
            <span class="scms-brand-badge mx-auto mb-2" style="width: 48px; height: 48px; font-size: 1.25rem;">
                <i class="bi bi-shield-fill-check"></i>
            </span>
            <h1 class="h4 fw-bold mb-1">Set a New Password</h1>
            <p class="text-muted small mb-0">Enter your recovery code and choose a strong new password.</p>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-danger small">
                <ul class="mb-0 ps-3">
                    <?php foreach ($errors as $err): ?>
                        <li><?= e($err) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <form method="POST" action="<?= e(appUrl('/reset-password.php')) ?>">
            <?= Csrf::field() ?>
            <input type="hidden" name="token" value="<?= e($token) ?>">
            <div class="mb-3">
                <label class="form-label small fw-semibold" for="email">Email Address</label>
                <input type="email" class="form-control" id="email" name="email" value="<?= e($email) ?>" required>
            </div>
            <div class="mb-3">
                <label class="form-label small fw-semibold" for="otp">6-Digit Recovery Code</label>
                <input type="text" class="form-control otp-input font-mono" id="otp" name="otp" maxlength="6" pattern="\d{6}" required>
            </div>
            <div class="mb-3">
                <label class="form-label small fw-semibold" for="password">New Password</label>
                <input type="password" class="form-control" id="password" name="password" data-password-strength required>
                <div class="progress mt-2" style="height: 6px;">
                    <div class="progress-bar" id="pwStrengthBar" style="width: 0%;"></div>
                </div>
                <small class="text-muted" id="pwStrengthLabel" style="font-size: 0.74rem;">Min 8 chars: upper, lower, digit, symbol</small>
            </div>
            <div class="mb-3">
                <label class="form-label small fw-semibold" for="confirm_password">Confirm New Password</label>
                <input type="password" class="form-control" id="confirm_password" name="confirm_password" required>
            </div>
            <button type="submit" class="btn btn-primary w-100 py-2 fw-semibold">Update Password</button>
        </form>
    </div>
</div>
<?php include __DIR__ . '/includes/footer.php'; ?>
