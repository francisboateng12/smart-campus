<?php
declare(strict_types=1);

namespace SCMS\Security;

use PDO;
use SessionHandlerInterface;

/**
 * MySQL-backed PHP Session Handler for stateless/serverless environments (e.g., Vercel).
 */
final class DbSessionHandler implements SessionHandlerInterface
{
    private PDO $pdo;
    private int $ttl;

    public function __construct(PDO $pdo, int $ttl = 1800)
    {
        $this->pdo = $pdo;
        $this->ttl = max(300, $ttl);
        $this->ensureTable();
    }

    private function ensureTable(): void
    {
        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS `php_sessions` (
                `id` VARCHAR(128) NOT NULL,
                `data` MEDIUMBLOB NOT NULL,
                `last_activity` INT UNSIGNED NOT NULL,
                PRIMARY KEY (`id`),
                KEY `idx_php_sessions_activity` (`last_activity`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );
    }

    public function open(string $path, string $name): bool
    {
        return true;
    }

    public function close(): bool
    {
        return true;
    }

    public function read(string $id): string|false
    {
        $stmt = $this->pdo->prepare('SELECT data, last_activity FROM php_sessions WHERE id = ? LIMIT 1');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            return '';
        }
        if (((int) $row['last_activity'] + $this->ttl) < time()) {
            $this->destroy($id);
            return '';
        }
        return (string) $row['data'];
    }

    public function write(string $id, string $data): bool
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO php_sessions (id, data, last_activity) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE data = VALUES(data), last_activity = VALUES(last_activity)'
        );
        return $stmt->execute([$id, $data, time()]);
    }

    public function destroy(string $id): bool
    {
        $stmt = $this->pdo->prepare('DELETE FROM php_sessions WHERE id = ?');
        return $stmt->execute([$id]);
    }

    public function gc(int $max_lifetime): int|false
    {
        $cutoff = time() - max($max_lifetime, $this->ttl);
        $stmt = $this->pdo->prepare('DELETE FROM php_sessions WHERE last_activity < ?');
        $stmt->execute([$cutoff]);
        return $stmt->rowCount();
    }
}
