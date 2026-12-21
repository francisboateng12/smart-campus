<?php
declare(strict_types=1);

namespace SCMS\Security;

use PDO;
use SCMS\Config\Database;

final class Auth
{
    private static ?array $cachedUser = null;

    public static function check(): bool
    {
        return self::user() !== null;
    }

    public static function user(): ?array
    {
        Session::start();
        $userId = $_SESSION['user_id'] ?? null;
        if (!$userId) {
            return null;
        }

        if (self::$cachedUser !== null && (int) self::$cachedUser['id'] === (int) $userId) {
            return self::$cachedUser;
        }

        $pdo = Database::connection();
        $stmt = $pdo->prepare(
            'SELECT u.*, d.name AS department_name, d.code AS department_code,
                    s.id AS student_profile_id, s.student_number, s.level_year, s.admission_year, s.academic_status, s.advisor_name,
                    l.id AS lecturer_profile_id, l.staff_number, l.title AS lecturer_title, l.specialization, l.office_location
             FROM users u
             LEFT JOIN departments d ON d.id = u.department_id
             LEFT JOIN students s ON s.user_id = u.id
             LEFT JOIN lecturers l ON l.user_id = u.id
             WHERE u.id = ? LIMIT 1'
        );
        $stmt->execute([(int) $userId]);
        $user = $stmt->fetch();

        if (!$user || $user['status'] !== 'active') {
            self::logout(false);
            return null;
        }

        self::$cachedUser = $user;
        return $user;
    }

    public static function requireLogin(): array
    {
        $user = self::user();
        if ($user === null) {
            Session::setFlash('warning', 'Please sign in to access that page.');
            redirect('/login.php');
        }
        return $user;
    }

    /**
     * @param string|string[] $roles
     */
    public static function requireRole(string|array $roles): array
    {
        $user = self::requireLogin();
        $allowed = is_array($roles) ? $roles : [$roles];
        if (!in_array($user['role'], $allowed, true)) {
            $pdo = Database::connection();
            AuditLogger::logAudit(
                $pdo,
                (int) $user['id'],
                $user['role'],
                'rbac.access_denied',
                'route',
                $_SERVER['REQUEST_URI'] ?? '',
                'Unauthorized role attempted to access protected route.',
                'warning'
            );
            http_response_code(403);
            Session::setFlash('danger', 'Access denied: you do not have permission to view that area.');
            redirect(self::dashboardPathForRole($user['role']));
        }
        return $user;
    }

    public static function hasPermission(string $role, string $permissionKey): bool
    {
        $pdo = Database::connection();
        $stmt = $pdo->prepare(
            'SELECT is_enabled FROM role_permissions WHERE role = ? AND permission_key = ? LIMIT 1'
        );
        $stmt->execute([$role, $permissionKey]);
        $val = $stmt->fetchColumn();
        if ($val === false) {
            return $role === 'admin';
        }
        return (int) $val === 1;
    }

    public static function loginUser(int $userId, string $authMethod = 'password_2fa'): void
    {
        Session::start();
        Session::regenerate();
        $_SESSION['user_id'] = $userId;
        $_SESSION['auth_method'] = $authMethod;
        $_SESSION['authenticated_at'] = time();
        unset(
            $_SESSION['pending_2fa_user_id'],
            $_SESSION['pending_2fa_purpose'],
            $_SESSION['pending_2fa_email'],
            $_SESSION['pending_2fa_demo_code'],
            $_SESSION['webauthn_auth_challenge']
        );
        self::$cachedUser = null;

        $pdo = Database::connection();
        $upd = $pdo->prepare(
            'UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = UTC_TIMESTAMP(), last_login_ip = ? WHERE id = ?'
        );
        $upd->execute([clientIp(), $userId]);
    }

    public static function logout(bool $destroySession = true): void
    {
        self::$cachedUser = null;
        if ($destroySession) {
            Session::destroy();
        } else {
            $_SESSION = [];
        }
    }

    public static function dashboardPathForRole(string $role): string
    {
        return match ($role) {
            'admin' => '/admin/dashboard.php',
            'lecturer' => '/lecturer/dashboard.php',
            'student' => '/student/dashboard.php',
            default => '/index.php',
        };
    }

    /**
     * Verifies email + password against Argon2id + Salt + Pepper, checking account lockouts & suspension.
     * @return array{ok: bool, user?: array, error?: string, status_code?: string}
     */
    public static function verifyCredentials(PDO $pdo, string $email, string $password): array
    {
        $email = strtolower(trim($email));
        $stmt = $pdo->prepare(
            'SELECT u.*, pc.salt, pc.password_hash, pc.algorithm
             FROM users u
             INNER JOIN password_credentials pc ON pc.user_id = u.id
             WHERE u.email = ? LIMIT 1'
        );
        $stmt->execute([$email]);
        $user = $stmt->fetch();

        if (!$user) {
            AuditLogger::logLogin($pdo, null, $email, 'password_2fa', 'failed_credentials', 'Unknown email address');
            return ['ok' => false, 'error' => 'Invalid email address or password.', 'status_code' => 'invalid'];
        }

        if ($user['status'] === 'suspended') {
            AuditLogger::logLogin($pdo, (int) $user['id'], $email, 'password_2fa', 'suspended', 'Account suspended');
            return ['ok' => false, 'error' => 'Your account has been suspended by the Administrator.', 'status_code' => 'suspended'];
        }

        if (!empty($user['locked_until']) && strtotime((string) $user['locked_until']) > time()) {
            $remainingMin = (int) ceil((strtotime((string) $user['locked_until']) - time()) / 60);
            AuditLogger::logLogin($pdo, (int) $user['id'], $email, 'password_2fa', 'locked_out', 'Account temporarily locked', true);
            return [
                'ok' => false,
                'error' => "Account temporarily locked due to repeated failed attempts. Try again in {$remainingMin} minute(s).",
                'status_code' => 'locked',
            ];
        }

        $isValid = PasswordHasher::verify($password, (string) $user['salt'], (string) $user['password_hash']);
        if (!$isValid) {
            $maxAttempts = envInt('LOGIN_MAX_ATTEMPTS', 5);
            $lockSeconds = envInt('LOGIN_LOCKOUT_SECONDS', 900);
            $newAttempts = ((int) $user['failed_login_attempts']) + 1;

            if ($newAttempts >= $maxAttempts) {
                $lockedUntil = gmdate('Y-m-d H:i:s', time() + $lockSeconds);
                $upd = $pdo->prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?');
                $upd->execute([$newAttempts, $lockedUntil, (int) $user['id']]);
                AuditLogger::logLogin($pdo, (int) $user['id'], $email, 'password_2fa', 'locked_out', 'Max password attempts exceeded', true);
                AuditLogger::logAudit(
                    $pdo,
                    (int) $user['id'],
                    $user['role'],
                    'auth.account_locked',
                    'user',
                    (string) $user['id'],
                    "Account {$email} locked after {$newAttempts} failed login attempts.",
                    'critical'
                );
                return [
                    'ok' => false,
                    'error' => 'Too many failed attempts. Your account has been locked for 15 minutes.',
                    'status_code' => 'locked',
                ];
            }

            $upd = $pdo->prepare('UPDATE users SET failed_login_attempts = ? WHERE id = ?');
            $upd->execute([$newAttempts, (int) $user['id']]);
            AuditLogger::logLogin($pdo, (int) $user['id'], $email, 'password_2fa', 'failed_credentials', 'Incorrect password');
            $left = $maxAttempts - $newAttempts;
            return [
                'ok' => false,
                'error' => "Invalid email address or password. ({$left} attempt(s) remaining before lockout.)",
                'status_code' => 'invalid',
            ];
        }

        // Password verified; clear password attempt counter (still requires 2FA before full session)
        $pdo->prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?')
            ->execute([(int) $user['id']]);

        return ['ok' => true, 'user' => $user];
    }
}
