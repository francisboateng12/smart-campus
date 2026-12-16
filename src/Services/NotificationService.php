<?php
declare(strict_types=1);

namespace SCMS\Services;

use PDO;

final class NotificationService
{
    public static function notify(
        PDO $pdo,
        int $userId,
        string $title,
        string $message,
        string $category = 'system',
        ?string $linkUrl = null,
        bool $sendEmail = false
    ): void {
        $stmt = $pdo->prepare(
            'INSERT INTO notifications (user_id, title, message, category, link_url) VALUES (?, ?, ?, ?, ?)'
        );
        $stmt->execute([$userId, $title, $message, $category, $linkUrl]);

        if ($sendEmail) {
            $uStmt = $pdo->prepare('SELECT email, full_name FROM users WHERE id = ? AND status = "active" LIMIT 1');
            $uStmt->execute([$userId]);
            $user = $uStmt->fetch();
            if ($user) {
                $html = '<div style="font-family:Arial,sans-serif;max-width:560px;margin:0 auto;padding:20px;border:1px solid #e2e8f0;border-radius:10px;">'
                    . '<h3 style="color:#1e3a8a;margin-top:0;">' . e($title) . '</h3>'
                    . '<p style="color:#334155;line-height:1.6;">' . nl2br(e($message)) . '</p>'
                    . '<p style="color:#94a3b8;font-size:12px;">Smart Campus Management System Notification</p>'
                    . '</div>';
                Mailer::send((string) $user['email'], (string) $user['full_name'], 'SCMS: ' . $title, $html, $message);
            }
        }
    }

    public static function notifyUsersByRole(
        PDO $pdo,
        string $targetRole,
        string $title,
        string $message,
        string $category = 'announcement',
        ?string $linkUrl = null,
        ?int $departmentId = null
    ): void {
        $sql = "SELECT id FROM users WHERE status = 'active'";
        $params = [];
        if ($targetRole !== 'all') {
            $sql .= ' AND role = ?';
            $params[] = $targetRole;
        }
        if ($departmentId !== null) {
            $sql .= ' AND department_id = ?';
            $params[] = $departmentId;
        }
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $ids = $stmt->fetchAll(PDO::FETCH_COLUMN);

        $ins = $pdo->prepare(
            'INSERT INTO notifications (user_id, title, message, category, link_url) VALUES (?, ?, ?, ?, ?)'
        );
        foreach ($ids as $uid) {
            $ins->execute([(int) $uid, $title, $message, $category, $linkUrl]);
        }
    }

    public static function notifyCourseStudents(
        PDO $pdo,
        int $courseId,
        string $title,
        string $message,
        string $category = 'academic',
        ?string $linkUrl = null
    ): void {
        $stmt = $pdo->prepare(
            "SELECT s.user_id FROM enrolments e
             INNER JOIN students s ON s.id = e.student_id
             WHERE e.course_id = ? AND e.status = 'enrolled'"
        );
        $stmt->execute([$courseId]);
        $ids = $stmt->fetchAll(PDO::FETCH_COLUMN);

        $ins = $pdo->prepare(
            'INSERT INTO notifications (user_id, title, message, category, link_url) VALUES (?, ?, ?, ?, ?)'
        );
        foreach ($ids as $uid) {
            $ins->execute([(int) $uid, $title, $message, $category, $linkUrl]);
        }
    }

    public static function unreadCount(PDO $pdo, int $userId): int
    {
        $stmt = $pdo->prepare('SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0');
        $stmt->execute([$userId]);
        return (int) $stmt->fetchColumn();
    }
}
