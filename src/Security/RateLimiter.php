<?php
declare(strict_types=1);

namespace SCMS\Security;

use PDO;

final class RateLimiter
{
    public static function check(PDO $pdo, string $key, int $maxHits, int $windowSeconds, int $blockSeconds): array
    {
        $now = time();
        $stmt = $pdo->prepare('SELECT id, hits, window_start, blocked_until FROM rate_limits WHERE rate_key = ? LIMIT 1');
        $stmt->execute([$key]);
        $row = $stmt->fetch();

        if ($row && !empty($row['blocked_until'])) {
            $blockedUntil = strtotime((string) $row['blocked_until']);
            if ($blockedUntil > $now) {
                return [
                    'allowed' => false,
                    'retry_after' => $blockedUntil - $now,
                ];
            }
        }

        if (!$row) {
            $ins = $pdo->prepare('INSERT INTO rate_limits (rate_key, hits, window_start, blocked_until) VALUES (?, 1, UTC_TIMESTAMP(), NULL)');
            $ins->execute([$key]);
            return ['allowed' => true, 'retry_after' => 0];
        }

        $windowStart = strtotime((string) $row['window_start']);
        if (($now - $windowStart) > $windowSeconds) {
            $upd = $pdo->prepare('UPDATE rate_limits SET hits = 1, window_start = UTC_TIMESTAMP(), blocked_until = NULL WHERE id = ?');
            $upd->execute([(int) $row['id']]);
            return ['allowed' => true, 'retry_after' => 0];
        }

        $newHits = ((int) $row['hits']) + 1;
        if ($newHits > $maxHits) {
            $blockedUntilStr = gmdate('Y-m-d H:i:s', $now + $blockSeconds);
            $upd = $pdo->prepare('UPDATE rate_limits SET hits = ?, blocked_until = ? WHERE id = ?');
            $upd->execute([$newHits, $blockedUntilStr, (int) $row['id']]);
            return [
                'allowed' => false,
                'retry_after' => $blockSeconds,
            ];
        }

        $upd = $pdo->prepare('UPDATE rate_limits SET hits = ? WHERE id = ?');
        $upd->execute([$newHits, (int) $row['id']]);
        return ['allowed' => true, 'retry_after' => 0];
    }

    public static function clear(PDO $pdo, string $key): void
    {
        $stmt = $pdo->prepare('DELETE FROM rate_limits WHERE rate_key = ?');
        $stmt->execute([$key]);
    }
}
