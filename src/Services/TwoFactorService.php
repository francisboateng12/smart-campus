<?php
declare(strict_types=1);

namespace SCMS\Services;

use PDO;

final class TwoFactorService
{
    /**
     * Issues a fresh 6-digit CSPRNG OTP, invalidates prior unconsumed codes for the same purpose,
     * and dispatches it to the user's email address via Mailer.
     *
     * @return array{ok: bool, transport?: string, cooldown_remaining?: int, expires_at?: string, error?: string}
     */
    public static function issueCode(PDO $pdo, int $userId, string $email, string $fullName, string $purpose = 'login', bool $enforceCooldown = false): array
    {
        $now = time();
        $cooldownSeconds = envInt('OTP_RESEND_COOLDOWN_SECONDS', 60);
        $expirySeconds = envInt('OTP_EXPIRY_SECONDS', 600);
        $maxAttempts = envInt('OTP_MAX_ATTEMPTS', 5);

        if ($enforceCooldown) {
            $latestStmt = $pdo->prepare(
                'SELECT resend_available_at FROM two_factor_verifications
                 WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL
                 ORDER BY id DESC LIMIT 1'
            );
            $latestStmt->execute([$userId, $purpose]);
            $resendAt = $latestStmt->fetchColumn();
            if (is_string($resendAt) && strtotime($resendAt) > $now) {
                $wait = strtotime($resendAt) - $now;
                return [
                    'ok' => false,
                    'cooldown_remaining' => $wait,
                    'error' => "Please wait {$wait} seconds before requesting a new verification code.",
                ];
            }
        }

        // Invalidate previous active codes for this user + purpose
        $pdo->prepare(
            'UPDATE two_factor_verifications SET consumed_at = UTC_TIMESTAMP() WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL'
        )->execute([$userId, $purpose]);

        $otp = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        $codeHash = password_hash($otp, PASSWORD_DEFAULT);
        $expiresAt = gmdate('Y-m-d H:i:s', $now + $expirySeconds);
        $resendAvailableAt = gmdate('Y-m-d H:i:s', $now + $cooldownSeconds);

        $ins = $pdo->prepare(
            'INSERT INTO two_factor_verifications (user_id, purpose, code_hash, expires_at, attempts, max_attempts, resend_available_at, ip_address)
             VALUES (?, ?, ?, ?, 0, ?, ?, ?)'
        );
        $ins->execute([
            $userId,
            $purpose,
            $codeHash,
            $expiresAt,
            $maxAttempts,
            $resendAvailableAt,
            clientIp(),
        ]);

        $mailResult = Mailer::sendTwoFactorCode($email, $fullName, $otp, (int) ceil($expirySeconds / 60));
        if (!$mailResult['sent']) {
            return [
                'ok' => false,
                'error' => 'Could not deliver the 2FA verification email: ' . ($mailResult['error'] ?? 'SMTP error'),
            ];
        }

        return [
            'ok' => true,
            'transport' => $mailResult['transport'],
            'expires_at' => $expiresAt,
            'cooldown_seconds' => $cooldownSeconds,
            'otp_plain' => $otp,
        ];
    }

    /**
     * @return array{ok: bool, error?: string, exhausted?: bool}
     */
    public static function verifyCode(PDO $pdo, int $userId, string $submittedCode, string $purpose = 'login'): array
    {
        $submittedCode = preg_replace('/\s+/', '', trim($submittedCode)) ?? '';
        if (!preg_match('/^\d{6}$/', $submittedCode)) {
            return ['ok' => false, 'error' => 'Please enter a valid 6-digit numeric verification code.'];
        }

        $stmt = $pdo->prepare(
            'SELECT * FROM two_factor_verifications
             WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL
             ORDER BY id DESC LIMIT 1'
        );
        $stmt->execute([$userId, $purpose]);
        $record = $stmt->fetch();

        if (!$record) {
            return ['ok' => false, 'error' => 'No active verification code found. Please request a new code.'];
        }

        if (strtotime((string) $record['expires_at']) < time()) {
            $pdo->prepare('UPDATE two_factor_verifications SET consumed_at = UTC_TIMESTAMP() WHERE id = ?')
                ->execute([(int) $record['id']]);
            return ['ok' => false, 'error' => 'Your verification code has expired. Please request a new code.'];
        }

        $attempts = (int) $record['attempts'];
        $maxAttempts = (int) $record['max_attempts'];
        if ($attempts >= $maxAttempts) {
            $pdo->prepare('UPDATE two_factor_verifications SET consumed_at = UTC_TIMESTAMP() WHERE id = ?')
                ->execute([(int) $record['id']]);
            return [
                'ok' => false,
                'exhausted' => true,
                'error' => 'Maximum verification attempts exceeded. Please request a new code.',
            ];
        }

        if (!password_verify($submittedCode, (string) $record['code_hash'])) {
            $newAttempts = $attempts + 1;
            if ($newAttempts >= $maxAttempts) {
                $pdo->prepare('UPDATE two_factor_verifications SET attempts = ?, consumed_at = UTC_TIMESTAMP() WHERE id = ?')
                    ->execute([$newAttempts, (int) $record['id']]);
                return [
                    'ok' => false,
                    'exhausted' => true,
                    'error' => 'Incorrect code. Maximum attempts reached; please request a new code.',
                ];
            }
            $pdo->prepare('UPDATE two_factor_verifications SET attempts = ? WHERE id = ?')
                ->execute([$newAttempts, (int) $record['id']]);
            $left = $maxAttempts - $newAttempts;
            return [
                'ok' => false,
                'error' => "Invalid verification code. {$left} attempt(s) remaining.",
            ];
        }

        $pdo->prepare('UPDATE two_factor_verifications SET consumed_at = UTC_TIMESTAMP() WHERE id = ?')
            ->execute([(int) $record['id']]);

        return ['ok' => true];
    }

    public static function getStatus(PDO $pdo, int $userId, string $purpose = 'login'): array
    {
        $stmt = $pdo->prepare(
            'SELECT expires_at, attempts, max_attempts, resend_available_at
             FROM two_factor_verifications
             WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL
             ORDER BY id DESC LIMIT 1'
        );
        $stmt->execute([$userId, $purpose]);
        $row = $stmt->fetch();
        if (!$row) {
            return ['active' => false, 'expires_in' => 0, 'cooldown_in' => 0, 'attempts_left' => 0];
        }
        $now = time();
        return [
            'active' => strtotime((string) $row['expires_at']) > $now,
            'expires_in' => max(0, strtotime((string) $row['expires_at']) - $now),
            'cooldown_in' => max(0, strtotime((string) $row['resend_available_at']) - $now),
            'attempts_left' => max(0, (int) $row['max_attempts'] - (int) $row['attempts']),
        ];
    }
}
