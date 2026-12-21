<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\PasswordHasher;
use SCMS\Security\Session;
use SCMS\Security\Validator;
use SCMS\Services\NotificationService;

$user = Auth::requireLogin();
$pdo = Database::connection();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Csrf::requireValidPost();
    $action = $_POST['action'] ?? '';

    if ($action === 'update_profile') {
        $fullName = Validator::cleanString($_POST['full_name'] ?? '', 150);
        $phone = Validator::cleanString($_POST['phone'] ?? '', 30);
        $programme = Validator::cleanString($_POST['programme'] ?? '', 150);
        $bio = Validator::cleanString($_POST['bio'] ?? '', 600);

        if (mb_strlen($fullName) < 3 || !Validator::isValidPhone($phone)) {
            Session::setFlash('danger', 'Please provide a valid full name and phone number.');
        } else {
            $pdo->prepare('UPDATE users SET full_name = ?, phone = ?, programme = ?, bio = ? WHERE id = ?')
                ->execute([$fullName, $phone, $programme, $bio, (int) $user['id']]);
            if ($user['role'] === 'student' && !empty($user['student_profile_id'])) {
                $pdo->prepare('UPDATE students SET programme = ? WHERE id = ?')
                    ->execute([$programme, (int) $user['student_profile_id']]);
            }
            AuditLogger::logAudit($pdo, (int) $user['id'], (string) $user['role'], 'profile.updated', 'user', (string) $user['id'], 'Updated personal profile details.', 'info');
            Session::setFlash('success', 'Profile information updated.');
        }
        redirect('/profile.php');
    }

    if ($action === 'upload_avatar') {
        $allowed = [
            'image/jpeg' => ['jpg', 'jpeg'],
            'image/png' => ['png'],
            'image/webp' => ['webp'],
        ];
        $check = Validator::validateUpload($_FILES['avatar'] ?? [], $allowed, 2 * 1024 * 1024);
        if (!$check['ok']) {
            Session::setFlash('danger', $check['error'] ?? 'Invalid image upload.');
        } else {
            $newFilename = 'avatar_' . (int) $user['id'] . '_' . bin2hex(random_bytes(8)) . '.' . $check['ext'];
            $uploadDir = SCMS_ROOT . '/assets/uploads/avatars';
            $destPath = $uploadDir . '/' . $newFilename;
            $savedRelPath = null;

            if (is_dir($uploadDir) && is_writable($uploadDir) && @move_uploaded_file($_FILES['avatar']['tmp_name'], $destPath)) {
                $savedRelPath = 'assets/uploads/avatars/' . $newFilename;
            } else {
                $bin = file_get_contents($_FILES['avatar']['tmp_name']);
                if ($bin !== false) {
                    $fileKey = bin2hex(random_bytes(16));
                    $pdo->prepare(
                        'INSERT INTO stored_files (file_key, category, original_name, mime_type, file_size, content)
                         VALUES (?, "avatar", ?, ?, ?, ?)'
                    )->execute([$fileKey, $newFilename, $check['mime'], $check['size'], $bin]);
                    $savedRelPath = 'file.php?k=' . $fileKey;
                }
            }

            if ($savedRelPath !== null) {
                if (!empty($user['avatar_path']) && !str_starts_with((string) $user['avatar_path'], 'file.php')) {
                    $oldPath = SCMS_ROOT . '/' . ltrim((string) $user['avatar_path'], '/');
                    if (is_file($oldPath)) {
                        @unlink($oldPath);
                    }
                }
                $pdo->prepare('UPDATE users SET avatar_path = ? WHERE id = ?')->execute([$savedRelPath, (int) $user['id']]);
                AuditLogger::logAudit($pdo, (int) $user['id'], (string) $user['role'], 'profile.avatar_updated', 'user', (string) $user['id'], 'Uploaded new profile picture.', 'info');
                Session::setFlash('success', 'Profile picture updated successfully.');
            } else {
                Session::setFlash('danger', 'Failed to save uploaded image.');
            }
        }
        redirect('/profile.php');
    }

    if ($action === 'change_password') {
        $currentPassword = (string) ($_POST['current_password'] ?? '');
        $newPassword = (string) ($_POST['new_password'] ?? '');
        $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

        $credStmt = $pdo->prepare('SELECT salt, password_hash FROM password_credentials WHERE user_id = ? LIMIT 1');
        $credStmt->execute([(int) $user['id']]);
        $credRow = $credStmt->fetch();

        $pwErrors = Validator::passwordErrors($newPassword);
        if (!$credRow || !PasswordHasher::verify($currentPassword, (string) $credRow['salt'], (string) $credRow['password_hash'])) {
            Session::setFlash('danger', 'Your current password is incorrect.');
        } elseif (!empty($pwErrors)) {
            Session::setFlash('danger', implode(' ', $pwErrors));
        } elseif ($newPassword !== $confirmPassword) {
            Session::setFlash('danger', 'New password and confirmation do not match.');
        } else {
            $newCred = PasswordHasher::createCredential($newPassword);
            $pdo->prepare(
                'UPDATE password_credentials
                 SET algorithm = ?, salt = ?, password_hash = ?, pepper_version = ?, hash_params = ?, password_changed_at = UTC_TIMESTAMP()
                 WHERE user_id = ?'
            )->execute([
                $newCred['algorithm'],
                $newCred['salt'],
                $newCred['password_hash'],
                $newCred['pepper_version'],
                $newCred['hash_params'],
                (int) $user['id'],
            ]);
            AuditLogger::logAudit($pdo, (int) $user['id'], (string) $user['role'], 'profile.password_changed', 'user', (string) $user['id'], 'Changed account password; regenerated CSPRNG salt and Argon2id hash.', 'warning');
            NotificationService::notify($pdo, (int) $user['id'], 'Password Updated', 'Your account password was changed successfully.', 'security', '/profile.php', true);
            Session::setFlash('success', 'Password changed and re-hashed with a fresh salt and Argon2id.');
        }
        redirect('/profile.php');
    }
}

// Refresh user & load passkeys
$user = Auth::user();
$passkeysStmt = $pdo->prepare('SELECT id, device_name, authenticator_type, algorithm, sign_count, last_used_at, created_at FROM webauthn_credentials WHERE user_id = ? ORDER BY id DESC');
$passkeysStmt->execute([(int) $user['id']]);
$passkeys = $passkeysStmt->fetchAll();

$useDashboardLayout = true;
$pageTitle = 'Profile & Biometric Security';
include __DIR__ . '/includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/includes/sidebar.php'; ?>
    <main class="scms-main">
        <div class="d-flex flex-wrap justify-content-between align-items-center mb-4">
            <div>
                <h1 class="h3 fw-bold mb-1">Profile &amp; Biometric Passkeys</h1>
                <p class="text-muted small mb-0">Manage your personal details, avatar, password, and Fingerprint / Face ID / Windows Hello passkeys.</p>
            </div>
            <span class="badge bg-primary-subtle text-primary border border-primary-subtle px-3 py-2">
                <i class="bi bi-shield-lock me-1"></i> Role: <?= e(strtoupper($user['role'])) ?>
            </span>
        </div>

        <div class="row g-4">
            <!-- Profile Card + Avatar -->
            <div class="col-lg-5">
                <div class="scms-card p-4 mb-4">
                    <div class="d-flex align-items-center gap-3 mb-4">
                        <?php if (!empty($user['avatar_path'])): ?>
                            <img src="<?= e(appUrl('/' . ltrim($user['avatar_path'], '/'))) ?>" alt="Profile Picture" class="rounded-circle object-fit-cover border" style="width: 78px; height: 78px;">
                        <?php else: ?>
                            <div class="avatar-initials" style="width: 78px; height: 78px; font-size: 1.6rem;">
                                <?= e(strtoupper(substr($user['full_name'], 0, 2))) ?>
                            </div>
                        <?php endif; ?>
                        <div>
                            <h5 class="fw-bold mb-1"><?= e($user['full_name']) ?></h5>
                            <div class="small text-muted"><?= e($user['email']) ?></div>
                            <div class="small font-mono text-primary mt-1"><?= e($user['identifier_code']) ?></div>
                        </div>
                    </div>

                    <form method="POST" action="<?= e(appUrl('/profile.php')) ?>" enctype="multipart/form-data">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="upload_avatar">
                        <label class="form-label small fw-semibold" for="avatar">Upload Profile Picture (JPG, PNG, WebP &le; 2MB)</label>
                        <div class="input-group">
                            <input type="file" class="form-control form-control-sm" id="avatar" name="avatar" accept="image/jpeg,image/png,image/webp" required>
                            <button class="btn btn-outline-primary btn-sm" type="submit">Upload</button>
                        </div>
                    </form>
                </div>

                <!-- WebAuthn Biometrics Card -->
                <div class="scms-card p-4">
                    <div class="d-flex justify-content-between align-items-center mb-2">
                        <h5 class="fw-bold mb-0"><i class="bi bi-fingerprint text-primary me-2"></i>Biometric Passkeys</h5>
                        <span class="badge bg-success-subtle text-success">WebAuthn FIDO2</span>
                    </div>
                    <p class="small text-muted">
                        Enroll Fingerprint, Face ID, Windows Hello, or a hardware security key. Your device verifies biometrics locally; only a public key is stored.
                    </p>

                    <div id="passkeyStatusAlert" class="alert d-none small"></div>

                    <div class="input-group mb-3">
                        <input type="text" id="passkeyDeviceName" class="form-control form-control-sm" placeholder="Device label (e.g. MacBook Touch ID / Windows Hello)">
                        <button type="button" id="enrollPasskeyBtn" class="btn btn-primary btn-sm fw-semibold">
                            <i class="bi bi-plus-circle me-1"></i> Register Passkey
                        </button>
                    </div>

                    <?php if (empty($passkeys)): ?>
                        <div class="text-muted small border rounded p-3 bg-light text-center">
                            No biometric passkeys enrolled yet.
                        </div>
                    <?php else: ?>
                        <div class="list-group list-group-flush">
                            <?php foreach ($passkeys as $pk): ?>
                                <div class="list-group-item px-0 d-flex justify-content-between align-items-center">
                                    <div>
                                        <div class="fw-semibold small"><i class="bi bi-key me-1 text-primary"></i><?= e($pk['device_name']) ?></div>
                                        <div class="text-muted" style="font-size: 0.74rem;">
                                            Alg: <?= (int)$pk['algorithm'] === -7 ? 'ES256' : 'RS256' ?> &bull;
                                            SignCount: <?= (int)$pk['sign_count'] ?> &bull;
                                            Added: <?= e(date('M d, Y', strtotime($pk['created_at']))) ?>
                                        </div>
                                    </div>
                                    <button type="button" class="btn btn-outline-danger btn-sm remove-passkey-btn" data-id="<?= (int)$pk['id'] ?>" title="Remove Passkey">
                                        <i class="bi bi-trash"></i>
                                    </button>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>

            <!-- Update Personal Info + Change Password -->
            <div class="col-lg-7">
                <div class="scms-card p-4 mb-4">
                    <h5 class="fw-bold mb-3"><i class="bi bi-person-lines-fill text-primary me-2"></i>Personal &amp; Academic Details</h5>
                    <form method="POST" action="<?= e(appUrl('/profile.php')) ?>">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="update_profile">
                        <div class="row g-3">
                            <div class="col-md-6">
                                <label class="form-label small fw-semibold">Full Name</label>
                                <input type="text" class="form-control" name="full_name" value="<?= e($user['full_name']) ?>" required>
                            </div>
                            <div class="col-md-6">
                                <label class="form-label small fw-semibold">Email Address</label>
                                <input type="email" class="form-control bg-light" value="<?= e($user['email']) ?>" disabled>
                            </div>
                            <div class="col-md-6">
                                <label class="form-label small fw-semibold">Phone Number</label>
                                <input type="tel" class="form-control" name="phone" value="<?= e($user['phone']) ?>" required>
                            </div>
                            <div class="col-md-6">
                                <label class="form-label small fw-semibold">Department</label>
                                <input type="text" class="form-control bg-light" value="<?= e($user['department_name'] ?? 'Campus Administration') ?>" disabled>
                            </div>
                            <div class="col-12">
                                <label class="form-label small fw-semibold">Programme / Focus</label>
                                <input type="text" class="form-control" name="programme" value="<?= e($user['programme'] ?? '') ?>">
                            </div>
                            <div class="col-12">
                                <label class="form-label small fw-semibold">Bio / Academic Note</label>
                                <textarea class="form-control" name="bio" rows="3" placeholder="Tell students or faculty about your academic interests..."><?= e($user['bio'] ?? '') ?></textarea>
                            </div>
                        </div>
                        <button type="submit" class="btn btn-primary mt-3">
                            <i class="bi bi-save me-1"></i> Save Profile Changes
                        </button>
                    </form>
                </div>

                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3"><i class="bi bi-shield-lock text-warning me-2"></i>Change Password</h5>
                    <form method="POST" action="<?= e(appUrl('/profile.php')) ?>">
                        <?= Csrf::field() ?>
                        <input type="hidden" name="action" value="change_password">
                        <div class="row g-3">
                            <div class="col-12">
                                <label class="form-label small fw-semibold">Current Password</label>
                                <input type="password" class="form-control" name="current_password" required>
                            </div>
                            <div class="col-md-6">
                                <label class="form-label small fw-semibold">New Password</label>
                                <input type="password" class="form-control" name="new_password" data-password-strength required>
                                <div class="progress mt-2" style="height: 6px;">
                                    <div class="progress-bar" id="pwStrengthBar" style="width: 0%;"></div>
                                </div>
                                <small class="text-muted" id="pwStrengthLabel" style="font-size: 0.74rem;">Min 8 chars: upper, lower, number, symbol</small>
                            </div>
                            <div class="col-md-6">
                                <label class="form-label small fw-semibold">Confirm New Password</label>
                                <input type="password" class="form-control" name="confirm_password" required>
                            </div>
                        </div>
                        <button type="submit" class="btn btn-warning mt-3 fw-semibold">
                            <i class="bi bi-key me-1"></i> Update Password
                        </button>
                    </form>
                </div>
            </div>
        </div>
    </main>
</div>
<?php
$webauthnEndpoint = appUrl('/api/webauthn.php');
$csrfJs = Csrf::token();
$extraScripts = <<<HTML
<script>
document.addEventListener('DOMContentLoaded', () => {
    const enrollBtn = document.getElementById('enrollPasskeyBtn');
    const deviceInput = document.getElementById('passkeyDeviceName');
    const alertBox = document.getElementById('passkeyStatusAlert');

    const showAlert = (type, msg) => {
        alertBox.className = 'alert alert-' + type + ' small';
        alertBox.textContent = msg;
    };

    enrollBtn?.addEventListener('click', async () => {
        enrollBtn.disabled = true;
        try {
            const res = await SCMSWebAuthn.registerPasskey('{$webauthnEndpoint}', '{$csrfJs}', deviceInput.value || 'My Campus Device');
            showAlert('success', res.message);
            setTimeout(() => window.location.reload(), 900);
        } catch (err) {
            showAlert('danger', err.message || 'Passkey registration failed.');
            enrollBtn.disabled = false;
        }
    });

    document.querySelectorAll('.remove-passkey-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
            if (!window.confirm('Remove this biometric passkey?')) return;
            const id = Number(btn.getAttribute('data-id'));
            const res = await fetch('{$webauthnEndpoint}', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': '{$csrfJs}' },
                body: JSON.stringify({ action: 'delete_passkey', credential_row_id: id })
            });
            const data = await res.json();
            if (data.ok) window.location.reload();
        });
    });
});
</script>
HTML;
include __DIR__ . '/includes/footer.php';
