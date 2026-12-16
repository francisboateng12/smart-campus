<?php
declare(strict_types=1);

namespace SCMS\Security;

use PDO;

final class AuditLogger
{
    public static function logAudit(
        PDO $pdo,
        ?int $actorUserId,
        string $actorRole,
        string $action,
        ?string $targetType,
        ?string $targetId,
        string $description,
        string $severity = 'info',
        array $metadata = []
    ): void {
        try {
            $stmt = $pdo->prepare(
                'INSERT INTO audit_logs (actor_user_id, actor_role, action, target_type, target_id, description, metadata_json, ip_address, user_agent, severity)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $stmt->execute([
                $actorUserId,
                $actorRole,
                $action,
                $targetType,
                $targetId,
                $description,
                empty($metadata) ? null : json_encode($metadata, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                clientIp(),
                userAgent(),
                in_array($severity, ['info', 'warning', 'critical'], true) ? $severity : 'info',
            ]);
        } catch (\Throwable $e) {
            error_log('AuditLogger error: ' . $e->getMessage());
        }
    }

    public static function logLogin(
        PDO $pdo,
        ?int $userId,
        string $emailAttempted,
        string $authMethod,
        string $status,
        ?string $failureReason = null,
        bool $forceSuspicious = false
    ): void {
        try {
            $ip = clientIp();
            $isSuspicious = $forceSuspicious ? 1 : 0;

            if ($status !== 'success') {
                // Flag suspicious if 3+ failures from this IP or for this email in the last 15 minutes
                $check = $pdo->prepare(
                    "SELECT COUNT(*) FROM login_history
                     WHERE status <> 'success'
                       AND created_at >= (UTC_TIMESTAMP() - INTERVAL 15 MINUTE)
                       AND (ip_address = ? OR email_attempted = ?)"
                );
                $check->execute([$ip, $emailAttempted]);
                if ((int) $check->fetchColumn() >= 2) {
                    $isSuspicious = 1;
                }
            } elseif ($userId !== null) {
                // Flag if user logs in from a brand-new IP after previous successful logins
                $prevStmt = $pdo->prepare(
                    "SELECT ip_address FROM login_history WHERE user_id = ? AND status = 'success' ORDER BY id DESC LIMIT 1"
                );
                $prevStmt->execute([$userId]);
                $lastIp = $prevStmt->fetchColumn();
                if (is_string($lastIp) && $lastIp !== '' && $lastIp !== $ip) {
                    $isSuspicious = 1;
                }
            }

            $stmt = $pdo->prepare(
                'INSERT INTO login_history (user_id, email_attempted, ip_address, user_agent, auth_method, status, failure_reason, is_suspicious)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $stmt->execute([
                $userId,
                substr($emailAttempted, 0, 191),
                $ip,
                userAgent(),
                $authMethod,
                $status,
                $failureReason !== null ? substr($failureReason, 0, 255) : null,
                $isSuspicious,
            ]);
        } catch (\Throwable $e) {
            error_log('LoginHistory logger error: ' . $e->getMessage());
        }
    }
}
