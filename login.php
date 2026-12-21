<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\RateLimiter;
use SCMS\Security\Session;
use SCMS\Security\Validator;
use SCMS\Services\TwoFactorService;

Session::start();
if (Auth::check()) {
    redirect(Auth::dashboardPathForRole(Auth::user()['role']));
}

$pdo = Database::connection();
$error = '';
$emailValue = '';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();

    $emailValue = strtolower(Validator::cleanString($_POST['email'] ?? '', 191));
    $password = (string) ($_POST['password'] ?? '');

    $ipRate = RateLimiter::check($pdo, 'login_ip:' . clientIp(), 15, 300, 600);
    if (!$ipRate['allowed']) {
        $error = 'Too many login requests from your IP address. Please wait a few minutes.';
    } elseif (!Validator::isValidEmail($emailValue) || $password === '') {
        $error = 'Please enter a valid email address and password.';
    } else {
        $res = Auth::verifyCredentials($pdo, $emailValue, $password);
        if (!$res['ok']) {
            $error = $res['error'] ?? 'Authentication failed.';
        } else {
            $user = $res['user'];
            $otpResult = TwoFactorService::issueCode(
                $pdo,
                (int) $user['id'],
                (string) $user['email'],
                (string) $user['full_name'],
                'login',
                false
            );

            if (!$otpResult['ok']) {
                $error = $otpResult['error'] ?? 'Failed to dispatch 2FA verification code.';
            } else {
                Session::regenerate();
                $_SESSION['pending_2fa_user_id'] = (int) $user['id'];
                $_SESSION['pending_2fa_purpose'] = 'login';
                $_SESSION['pending_2fa_email'] = (string) $user['email'];
                $_SESSION['pending_2fa_transport'] = $otpResult['transport'] ?? 'smtp';
                if (envBool('OTP_DEMO_AUTO_DISPLAY', false) && !empty($otpResult['otp_plain'])) {
                    $_SESSION['pending_2fa_demo_code'] = (string) $otpResult['otp_plain'];
                } else {
                    unset($_SESSION['pending_2fa_demo_code']);
                }

                AuditLogger::logAudit(
                    $pdo,
                    (int) $user['id'],
                    (string) $user['role'],
                    'auth.2fa_challenged',
                    'user',
                    (string) $user['id'],
                    'Credentials verified; Email 2FA challenge issued.',
                    'info'
                );

                Session::setFlash('info', 'Password verified! A 6-digit verification code has been sent to your email address.');
                redirect('/verify-2fa.php');
            }
        }
    }
}

$pageTitle = 'Secure Login';
include __DIR__ . '/includes/header.php';
?>
<div class="auth-wrapper">
    <div class="auth-card">
        <div class="text-center mb-4">
            <span class="scms-brand-badge mx-auto mb-2" style="width: 48px; height: 48px; font-size: 1.25rem;">
                <i class="bi bi-shield-lock-fill"></i>
            </span>
            <h1 class="h4 fw-bold mb-1">Sign In to SCMS</h1>
            <p class="text-muted small mb-0">Protected by Argon2id + Email 2FA &amp; WebAuthn Passkeys</p>
        </div>

        <?php if ($error !== ''): ?>
            <div class="alert alert-danger small"><i class="bi bi-exclamation-triangle me-1"></i> <?= e($error) ?></div>
        <?php endif; ?>

        <div id="webauthnAlert" class="alert d-none small"></div>

        <form method="POST" action="<?= e(appUrl('/login.php')) ?>" id="loginForm">
            <?= Csrf::field() ?>
            <div class="mb-3">
                <label class="form-label small fw-semibold" for="email">Email Address</label>
                <div class="input-group">
                    <span class="input-group-text bg-light"><i class="bi bi-envelope"></i></span>
                    <input type="email" class="form-control" id="email" name="email" value="<?= e($emailValue) ?>" placeholder="name@university.edu" required autofocus>
                </div>
            </div>

            <div class="mb-3">
                <div class="d-flex justify-content-between align-items-center mb-1">
                    <label class="form-label small fw-semibold mb-0" for="password">Password</label>
                    <a href="<?= e(appUrl('/forgot-password.php')) ?>" class="small text-decoration-none">Forgot password?</a>
                </div>
                <div class="input-group">
                    <span class="input-group-text bg-light"><i class="bi bi-key"></i></span>
                    <input type="password" class="form-control" id="password" name="password" placeholder="Enter your password" required>
                </div>
            </div>

            <button type="submit" class="btn btn-primary w-100 py-2 fw-semibold mb-3">
                <i class="bi bi-box-arrow-in-right me-1"></i> Continue to Email 2FA
            </button>
        </form>

        <div class="d-flex align-items-center my-3">
            <hr class="flex-grow-1">
            <span class="px-2 text-muted small">OR BIOMETRIC PASSKEY</span>
            <hr class="flex-grow-1">
        </div>

        <button type="button" id="passkeyLoginBtn" class="btn btn-outline-dark w-100 py-2 fw-semibold">
            <i class="bi bi-fingerprint me-1 text-primary"></i> Sign in with Fingerprint / Face ID / Windows Hello
        </button>
        <p class="text-muted text-center mt-2 mb-0" style="font-size: 0.75rem;">
            Uses FIDO2 WebAuthn public-key cryptography. No biometric images are ever stored.
        </p>

        <div class="text-center mt-4 pt-3 border-top small">
            New student or lecturer? <a href="<?= e(appUrl('/register.php')) ?>" class="fw-semibold text-decoration-none">Register an account</a>
        </div>
    </div>
</div>
<?php
$webauthnEndpoint = appUrl('/api/webauthn.php');
$csrfJs = Csrf::token();
$extraScripts = <<<HTML
<script>
document.addEventListener('DOMContentLoaded', () => {
    const btn = document.getElementById('passkeyLoginBtn');
    const alertBox = document.getElementById('webauthnAlert');
    const emailInput = document.getElementById('email');

    const showAlert = (type, msg) => {
        alertBox.className = 'alert alert-' + type + ' small';
        alertBox.textContent = msg;
    };

    btn.addEventListener('click', async () => {
        btn.disabled = true;
        const origHtml = btn.innerHTML;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Waiting for device biometric...';
        try {
            const res = await SCMSWebAuthn.authenticateWithPasskey('{$webauthnEndpoint}', '{$csrfJs}', emailInput.value || '');
            showAlert('success', 'Biometric verification succeeded! Redirecting...');
            window.location.href = res.redirect;
        } catch (err) {
            showAlert('danger', err.message || 'Biometric sign-in failed. Use your password + Email 2FA instead.');
            btn.disabled = false;
            btn.innerHTML = origHtml;
        }
    });
});
</script>
HTML;
include __DIR__ . '/includes/footer.php';
