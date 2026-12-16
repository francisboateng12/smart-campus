<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Csrf;
use SCMS\Security\RateLimiter;
use SCMS\Security\Session;
use SCMS\Security\Validator;
use SCMS\Services\Mailer;

Session::start();
$pdo = Database::connection();
$message = '';
$error = '';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $email = strtolower(Validator::cleanString($_POST['email'] ?? '', 191));
    $rate = RateLimiter::check($pdo, 'pwd_reset:' . clientIp(), 6, 900, 900);

    if (!$rate['allowed']) {
        $error = 'Too many password reset requests. Please try again later.';
    } elseif (!Validator::isValidEmail($email)) {
        $error = 'Please enter a valid email address.';
    } else {
        $stmt = $pdo->prepare("SELECT id, role, full_name, email, status FROM users WHERE email = ? LIMIT 1");
        $stmt->execute([$email]);
        $user = $stmt->fetch();

        if ($user && $user['status'] === 'active') {
            $token = bin2hex(random_bytes(24));
            $tokenHash = hash('sha256', $token);
            $otp = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
            $otpHash = password_hash($otp, PASSWORD_DEFAULT);
            $expiresAt = gmdate('Y-m-d H:i:s', time() + 900);

            $pdo->prepare('UPDATE password_resets SET used_at = UTC_TIMESTAMP() WHERE user_id = ? AND used_at IS NULL')
                ->execute([(int) $user['id']]);

            $pdo->prepare(
                'INSERT INTO password_resets (user_id, token_hash, otp_hash, expires_at, ip_address) VALUES (?, ?, ?, ?, ?)'
            )->execute([(int) $user['id'], $tokenHash, $otpHash, $expiresAt, clientIp()]);

            $resetUrl = fullAppOrigin() . appUrl('/reset-password.php?token=' . urlencode($token) . '&email=' . urlencode((string) $user['email']));
            Mailer::sendPasswordResetCode((string) $user['email'], (string) $user['full_name'], $otp, $resetUrl);
            AuditLogger::logAudit($pdo, (int) $user['id'], (string) $user['role'], 'auth.password_reset_requested', 'user', (string) $user['id'], 'Password reset OTP requested.', 'info');
        }

        // Uniform response to prevent email enumeration
        $message = 'If an active account exists for that email, a 6-digit reset code and link have been sent.';
    }
}

$pageTitle = 'Forgot Password';
include __DIR__ . '/includes/header.php';
?>
<div class="auth-wrapper">
    <div class="auth-card">
        <div class="text-center mb-4">
            <span class="scms-brand-badge mx-auto mb-2" style="width: 48px; height: 48px; font-size: 1.25rem;">
                <i class="bi bi-key-fill"></i>
            </span>
            <h1 class="h4 fw-bold mb-1">Reset Forgotten Password</h1>
            <p class="text-muted small mb-0">We will send a secure 6-digit recovery code to your registered email.</p>
        </div>

        <?php if ($error !== ''): ?>
            <div class="alert alert-danger small"><?= e($error) ?></div>
        <?php endif; ?>
        <?php if ($message !== ''): ?>
            <div class="alert alert-success small">
                <?= e($message) ?>
                <div class="mt-2">
                    <a href="<?= e(appUrl('/reset-password.php')) ?>" class="btn btn-sm btn-success">Proceed to Enter Reset Code</a>
                </div>
            </div>
        <?php endif; ?>

        <form method="POST" action="<?= e(appUrl('/forgot-password.php')) ?>">
            <?= Csrf::field() ?>
            <div class="mb-3">
                <label class="form-label small fw-semibold" for="email">Registered Email Address</label>
                <input type="email" class="form-control" id="email" name="email" placeholder="you@university.edu" required>
            </div>
            <button type="submit" class="btn btn-primary w-100 py-2 fw-semibold">
                <i class="bi bi-send me-1"></i> Send Recovery Code
            </button>
        </form>

        <div class="text-center mt-3 small">
            <a href="<?= e(appUrl('/login.php')) ?>" class="text-decoration-none">Back to Login</a>
        </div>
    </div>
</div>
<?php include __DIR__ . '/includes/footer.php'; ?>
