<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\RateLimiter;
use SCMS\Security\Session;
use SCMS\Services\TwoFactorService;

Session::start();
if (Auth::check()) {
    redirect(Auth::dashboardPathForRole(Auth::user()['role']));
}

$pendingUserId = (int) ($_SESSION['pending_2fa_user_id'] ?? 0);
if ($pendingUserId <= 0) {
    Session::setFlash('warning', 'Please enter your email and password first.');
    redirect('/login.php');
}

$pdo = Database::connection();
$uStmt = $pdo->prepare('SELECT id, role, full_name, email, status FROM users WHERE id = ? LIMIT 1');
$uStmt->execute([$pendingUserId]);
$pendingUser = $uStmt->fetch();

if (!$pendingUser || $pendingUser['status'] !== 'active') {
    unset($_SESSION['pending_2fa_user_id']);
    Session::setFlash('danger', 'Account is unavailable or suspended.');
    redirect('/login.php');
}

$error = '';
$infoMsg = '';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? 'verify';

    if ($action === 'resend') {
        $resendRate = RateLimiter::check($pdo, '2fa_resend:' . $pendingUserId, 5, 600, 600);
        if (!$resendRate['allowed']) {
            $error = 'Too many code resend requests. Please wait before trying again.';
        } else {
            $resend = TwoFactorService::issueCode(
                $pdo,
                $pendingUserId,
                (string) $pendingUser['email'],
                (string) $pendingUser['full_name'],
                'login',
                true
            );
            if ($resend['ok']) {
                $infoMsg = 'A fresh 6-digit verification code has been sent to your email.';
                $_SESSION['pending_2fa_transport'] = $resend['transport'] ?? 'smtp';
                if (envBool('OTP_DEMO_AUTO_DISPLAY', false) && !empty($resend['otp_plain'])) {
                    $_SESSION['pending_2fa_demo_code'] = (string) $resend['otp_plain'];
                }
                AuditLogger::logAudit($pdo, $pendingUserId, $pendingUser['role'], 'auth.2fa_resent', 'user', (string) $pendingUserId, 'User requested a new Email 2FA code.', 'info');
            } else {
                $error = $resend['error'] ?? 'Could not resend verification code.';
            }
        }
    } elseif ($action === 'cancel') {
        unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_purpose'], $_SESSION['pending_2fa_email'], $_SESSION['pending_2fa_demo_code']);
        redirect('/login.php');
    } else {
        $code = (string) ($_POST['code'] ?? '');
        $verify = TwoFactorService::verifyCode($pdo, $pendingUserId, $code, 'login');
        if ($verify['ok']) {
            Auth::loginUser($pendingUserId, 'password_2fa');
            AuditLogger::logLogin($pdo, $pendingUserId, (string) $pendingUser['email'], 'password_2fa', 'success');
            AuditLogger::logAudit(
                $pdo,
                $pendingUserId,
                $pendingUser['role'],
                'auth.login_success',
                'user',
                (string) $pendingUserId,
                "User {$pendingUser['email']} signed in via Password + Email 2FA.",
                'info'
            );
            Session::setFlash('success', 'Welcome back, ' . $pendingUser['full_name'] . '! Email 2FA verified.');
            redirect(Auth::dashboardPathForRole((string) $pendingUser['role']));
        } else {
            $error = $verify['error'] ?? 'Invalid verification code.';
            AuditLogger::logLogin($pdo, $pendingUserId, (string) $pendingUser['email'], 'password_2fa', 'failed_2fa', $error);
        }
    }
}

$status = TwoFactorService::getStatus($pdo, $pendingUserId, 'login');
$maskedEmail = preg_replace('/(^.).*(@.*$)/', '$1***$2', (string) $pendingUser['email']);
$transport = $_SESSION['pending_2fa_transport'] ?? 'smtp';
$demoOtp = (envBool('OTP_DEMO_AUTO_DISPLAY', false) && !empty($_SESSION['pending_2fa_demo_code']) && $status['active'])
    ? (string) $_SESSION['pending_2fa_demo_code']
    : '';

$pageTitle = 'Two-Factor Verification';
include __DIR__ . '/includes/header.php';
?>
<div class="auth-wrapper">
    <div class="auth-card">
        <div class="text-center mb-4">
            <span class="scms-brand-badge mx-auto mb-2" style="width: 48px; height: 48px; font-size: 1.25rem;">
                <i class="bi bi-envelope-check-fill"></i>
            </span>
            <h1 class="h4 fw-bold mb-1">Two-Factor Authentication</h1>
            <p class="text-muted small mb-0">
                Enter the 6-digit verification code sent to <strong><?= e((string) $maskedEmail) ?></strong>
            </p>
        </div>

        <?php if ($error !== ''): ?>
            <div class="alert alert-danger small"><?= e($error) ?></div>
        <?php endif; ?>
        <?php if ($infoMsg !== ''): ?>
            <div class="alert alert-success small"><?= e($infoMsg) ?></div>
        <?php endif; ?>

        <?php if ($demoOtp !== ''): ?>
            <div class="alert alert-primary border border-primary-subtle shadow-sm mb-3" role="alert">
                <div class="d-flex justify-content-between align-items-center mb-1">
                    <span class="small fw-bold text-primary"><i class="bi bi-bell-fill me-1"></i> Instant 2FA Verification Code</span>
                    <button type="button" class="btn btn-primary btn-sm py-0 px-2" id="fillDemoOtpBtn">Auto-Fill</button>
                </div>
                <div class="text-center py-2 bg-white rounded border my-2">
                    <span class="fs-3 fw-bold font-mono text-primary" style="letter-spacing: 0.35em;" id="demoOtpValue"><?= e($demoOtp) ?></span>
                </div>
                <div class="text-muted" style="font-size: 0.75rem;">
                    Displayed on-screen for instant verification (also emailed to <?= e((string) $maskedEmail) ?>).
                </div>
            </div>
        <?php endif; ?>

        <?php if ($transport === 'dev_log_fallback' && env('APP_ENV', 'production') === 'development'): ?>
            <div class="alert alert-warning small">
                <i class="bi bi-info-circle me-1"></i>
                Local SMTP server was unreachable; the email was recorded in <code>storage/logs/mail_outbox.log</code> for local development testing. Configure SMTP in <code>.env</code> for live inbox delivery.
            </div>
        <?php elseif (env('SMTP_HOST', '') === '127.0.0.1' && env('APP_ENV', 'production') === 'development'): ?>
            <div class="alert alert-info small">
                <i class="bi bi-envelope-paper me-1"></i>
                <strong>Local Mailpit Mode:</strong> Emails are captured locally at <a href="http://127.0.0.1:8025" target="_blank" class="fw-semibold">http://127.0.0.1:8025</a>. To send to real external inboxes (e.g. iCloud/Gmail), set your SMTP credentials in <code>.env</code>.
            </div>
        <?php endif; ?>

        <form method="POST" action="<?= e(appUrl('/verify-2fa.php')) ?>" class="mb-3">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="verify">
            <div class="mb-3">
                <label class="form-label small fw-semibold" for="code">6-Digit Verification Code</label>
                <input type="text" class="form-control otp-input font-mono" id="code" name="code" maxlength="6" pattern="\d{6}" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" required autofocus>
            </div>
            <div class="d-flex justify-content-between small text-muted mb-3">
                <span>Expires in: <strong id="expiryTimer">--:--</strong></span>
                <span>Attempts left: <strong><?= (int) $status['attempts_left'] ?></strong></span>
            </div>
            <button type="submit" class="btn btn-primary w-100 py-2 fw-semibold">
                <i class="bi bi-shield-check me-1"></i> Verify &amp; Access Portal
            </button>
        </form>

        <div class="d-flex justify-content-between align-items-center pt-2 border-top">
            <form method="POST" action="<?= e(appUrl('/verify-2fa.php')) ?>" class="m-0">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="resend">
                <button type="submit" class="btn btn-outline-secondary btn-sm" id="resendBtn" <?= $status['cooldown_in'] > 0 ? 'disabled' : '' ?>>
                    <i class="bi bi-arrow-clockwise me-1"></i>
                    <span id="resendLabel">
                        <?= $status['cooldown_in'] > 0 ? 'Resend in ' . (int) $status['cooldown_in'] . 's' : 'Resend Code' ?>
                    </span>
                </button>
            </form>

            <form method="POST" action="<?= e(appUrl('/verify-2fa.php')) ?>" class="m-0">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="cancel">
                <button type="submit" class="btn btn-link btn-sm text-muted text-decoration-none">Back to Login</button>
            </form>
        </div>
    </div>
</div>
<?php
$expSec = (int) $status['expires_in'];
$cdSec = (int) $status['cooldown_in'];
$extraScripts = <<<HTML
<script>
document.addEventListener('DOMContentLoaded', () => {
    let exp = {$expSec};
    let cd = {$cdSec};
    const expEl = document.getElementById('expiryTimer');
    const resendBtn = document.getElementById('resendBtn');
    const resendLabel = document.getElementById('resendLabel');

    const tick = () => {
        if (exp > 0) {
            const m = String(Math.floor(exp / 60)).padStart(2, '0');
            const s = String(exp % 60).padStart(2, '0');
            expEl.textContent = m + ':' + s;
            exp--;
        } else {
            expEl.textContent = 'Expired';
        }
        if (cd > 0) {
            resendBtn.disabled = true;
            resendLabel.textContent = 'Resend in ' + cd + 's';
            cd--;
        } else {
            resendBtn.disabled = false;
            resendLabel.textContent = 'Resend Code';
        }
    };
    tick();
    setInterval(tick, 1000);

    const fillBtn = document.getElementById('fillDemoOtpBtn');
    const demoVal = document.getElementById('demoOtpValue');
    const codeInput = document.getElementById('code');
    if (fillBtn && demoVal && codeInput) {
        fillBtn.addEventListener('click', () => {
            codeInput.value = demoVal.textContent.trim();
            codeInput.focus();
        });
    }
});
</script>
HTML;
include __DIR__ . '/includes/footer.php';
