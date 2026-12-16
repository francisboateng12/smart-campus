<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Security\Session;
use SCMS\Security\Validator;
use SCMS\Security\WebAuthnHelper;
use SCMS\Services\NotificationService;

Session::start();
$pdo = Database::connection();

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$body = [];
if ($method === 'POST') {
    $raw = file_get_contents('php://input');
    $decoded = json_decode((string) $raw, true);
    if (is_array($decoded)) {
        $body = $decoded;
    }
    $csrfToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($body['_csrf_token'] ?? null);
    if (!Csrf::verify(is_string($csrfToken) ? $csrfToken : null)) {
        jsonResponse(['ok' => false, 'error' => 'Invalid CSRF token.'], 403);
    }
}

$action = (string) ($body['action'] ?? $_GET['action'] ?? '');

try {
    if ($action === 'register_options') {
        $user = Auth::user();
        if (!$user) {
            jsonResponse(['ok' => false, 'error' => 'Authentication required.'], 401);
        }
        $stmt = $pdo->prepare('SELECT credential_id FROM webauthn_credentials WHERE user_id = ?');
        $stmt->execute([(int) $user['id']]);
        $existing = $stmt->fetchAll();

        $options = WebAuthnHelper::createRegistrationOptions($user, $existing);
        $_SESSION['webauthn_reg_challenge'] = $options['challenge_raw_b64'];
        $_SESSION['webauthn_reg_expires'] = time() + 180;

        jsonResponse(['ok' => true, 'publicKey' => $options['publicKey']]);
    }

    if ($action === 'register_verify') {
        $user = Auth::user();
        if (!$user) {
            jsonResponse(['ok' => false, 'error' => 'Authentication required.'], 401);
        }
        $challengeB64 = $_SESSION['webauthn_reg_challenge'] ?? '';
        $expires = (int) ($_SESSION['webauthn_reg_expires'] ?? 0);
        unset($_SESSION['webauthn_reg_challenge'], $_SESSION['webauthn_reg_expires']);

        if ($challengeB64 === '' || $expires < time()) {
            jsonResponse(['ok' => false, 'error' => 'Passkey registration challenge expired. Please try again.'], 400);
        }

        $challengeRaw = base64_decode($challengeB64, true);
        if ($challengeRaw === false) {
            jsonResponse(['ok' => false, 'error' => 'Corrupted challenge state.'], 400);
        }

        $verified = WebAuthnHelper::verifyRegistrationResponse(
            $body,
            $challengeRaw,
            fullAppOrigin(),
            WebAuthnHelper::rpId()
        );

        $deviceName = Validator::cleanString((string) ($body['device_name'] ?? 'Biometric Passkey'), 120);
        if ($deviceName === '') {
            $deviceName = 'Biometric Passkey';
        }
        $transports = is_array($body['transports'] ?? null) ? implode(',', array_map('strval', $body['transports'])) : '';
        $authType = str_contains($transports, 'internal') ? 'platform' : 'passkey';

        $ins = $pdo->prepare(
            'INSERT INTO webauthn_credentials (user_id, credential_id, public_key_pem, public_key_cose, algorithm, sign_count, aaguid, transports, device_name, authenticator_type)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        $ins->execute([
            (int) $user['id'],
            $verified['credential_id'],
            $verified['public_key_pem'],
            $verified['public_key_cose'],
            $verified['algorithm'],
            $verified['sign_count'],
            $verified['aaguid'],
            substr($transports, 0, 255),
            $deviceName,
            $authType,
        ]);

        AuditLogger::logAudit(
            $pdo,
            (int) $user['id'],
            (string) $user['role'],
            'webauthn.passkey_registered',
            'webauthn_credential',
            (string) $pdo->lastInsertId(),
            "Registered WebAuthn public-key passkey '{$deviceName}'.",
            'info'
        );

        NotificationService::notify(
            $pdo,
            (int) $user['id'],
            'Biometric Passkey Added',
            "A new passkey ({$deviceName}) was linked to your SCMS account.",
            'security',
            '/profile.php'
        );

        jsonResponse(['ok' => true, 'message' => 'Biometric passkey registered successfully!']);
    }

    if ($action === 'auth_options') {
        $email = strtolower(Validator::cleanString((string) ($_GET['email'] ?? ''), 191));
        $allowedIds = [];
        if ($email !== '') {
            $stmt = $pdo->prepare(
                'SELECT wc.credential_id
                 FROM webauthn_credentials wc
                 INNER JOIN users u ON u.id = wc.user_id
                 WHERE u.email = ? AND u.status = "active"'
            );
            $stmt->execute([$email]);
            $allowedIds = $stmt->fetchAll(PDO::FETCH_COLUMN);
            if (empty($allowedIds)) {
                jsonResponse(['ok' => false, 'error' => 'No biometric passkey is registered for this email yet. Please sign in with Password + Email 2FA and enroll a passkey in Profile.'], 404);
            }
        }

        $options = WebAuthnHelper::createAuthenticationOptions($allowedIds);
        $_SESSION['webauthn_auth_challenge'] = $options['challenge_raw_b64'];
        $_SESSION['webauthn_auth_expires'] = time() + 180;

        jsonResponse(['ok' => true, 'publicKey' => $options['publicKey']]);
    }

    if ($action === 'auth_verify') {
        $challengeB64 = $_SESSION['webauthn_auth_challenge'] ?? '';
        $expires = (int) ($_SESSION['webauthn_auth_expires'] ?? 0);
        unset($_SESSION['webauthn_auth_challenge'], $_SESSION['webauthn_auth_expires']);

        if ($challengeB64 === '' || $expires < time()) {
            jsonResponse(['ok' => false, 'error' => 'Passkey challenge expired. Please try again.'], 400);
        }

        $challengeRaw = base64_decode($challengeB64, true);
        if ($challengeRaw === false) {
            jsonResponse(['ok' => false, 'error' => 'Corrupted challenge state.'], 400);
        }

        $credentialId = (string) ($body['id'] ?? '');
        if ($credentialId === '') {
            jsonResponse(['ok' => false, 'error' => 'Missing WebAuthn credential ID.'], 400);
        }

        $stmt = $pdo->prepare(
            'SELECT wc.*, u.id AS uid, u.role, u.email, u.full_name, u.status, u.locked_until
             FROM webauthn_credentials wc
             INNER JOIN users u ON u.id = wc.user_id
             WHERE wc.credential_id = ? LIMIT 1'
        );
        $stmt->execute([$credentialId]);
        $cred = $stmt->fetch();

        if (!$cred) {
            AuditLogger::logLogin($pdo, null, 'webauthn:' . substr($credentialId, 0, 24), 'webauthn_passkey', 'failed_webauthn', 'Unknown credential ID', true);
            jsonResponse(['ok' => false, 'error' => 'Unrecognized passkey credential.'], 401);
        }

        if ($cred['status'] !== 'active') {
            AuditLogger::logLogin($pdo, (int) $cred['uid'], (string) $cred['email'], 'webauthn_passkey', 'suspended', 'Account suspended');
            jsonResponse(['ok' => false, 'error' => 'This account is suspended.'], 403);
        }

        if (!empty($cred['locked_until']) && strtotime((string) $cred['locked_until']) > time()) {
            AuditLogger::logLogin($pdo, (int) $cred['uid'], (string) $cred['email'], 'webauthn_passkey', 'locked_out', 'Account locked', true);
            jsonResponse(['ok' => false, 'error' => 'This account is temporarily locked.'], 423);
        }

        $verify = WebAuthnHelper::verifyAuthenticationResponse(
            $body,
            $cred,
            $challengeRaw,
            fullAppOrigin(),
            WebAuthnHelper::rpId()
        );

        $pdo->prepare('UPDATE webauthn_credentials SET sign_count = ?, last_used_at = UTC_TIMESTAMP() WHERE id = ?')
            ->execute([$verify['new_sign_count'], (int) $cred['id']]);

        Auth::loginUser((int) $cred['uid'], 'webauthn_passkey');
        AuditLogger::logLogin(
            $pdo,
            (int) $cred['uid'],
            (string) $cred['email'],
            'webauthn_passkey',
            'success',
            $verify['sign_count_warning'] ? 'Authenticator signCount did not increment' : null,
            $verify['sign_count_warning']
        );
        AuditLogger::logAudit(
            $pdo,
            (int) $cred['uid'],
            (string) $cred['role'],
            'auth.webauthn_login_success',
            'webauthn_credential',
            (string) $cred['id'],
            "Signed in via WebAuthn passkey ({$cred['device_name']}).",
            $verify['sign_count_warning'] ? 'warning' : 'info'
        );

        Session::setFlash('success', 'Signed in via biometric passkey (' . $cred['device_name'] . ').');
        jsonResponse([
            'ok' => true,
            'redirect' => appUrl(Auth::dashboardPathForRole((string) $cred['role'])),
        ]);
    }

    if ($action === 'delete_passkey') {
        $user = Auth::user();
        if (!$user) {
            jsonResponse(['ok' => false, 'error' => 'Authentication required.'], 401);
        }
        $credRowId = (int) ($body['credential_row_id'] ?? 0);
        $del = $pdo->prepare('DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?');
        $del->execute([$credRowId, (int) $user['id']]);
        if ($del->rowCount() > 0) {
            AuditLogger::logAudit($pdo, (int) $user['id'], (string) $user['role'], 'webauthn.passkey_removed', 'webauthn_credential', (string) $credRowId, 'Removed registered passkey.', 'warning');
        }
        jsonResponse(['ok' => true]);
    }

    jsonResponse(['ok' => false, 'error' => 'Unknown WebAuthn action.'], 400);
} catch (Throwable $e) {
    error_log('WebAuthn API error: ' . $e->getMessage());
    jsonResponse(['ok' => false, 'error' => $e->getMessage()], 400);
}
