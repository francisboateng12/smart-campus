<?php
declare(strict_types=1);

/**
 * Idempotent Cloud / CLI Database Initializer.
 * Connects to the configured DB_NAME (works even when the host does not allow CREATE DATABASE),
 * creates any missing tables from schema.sql, and seeds initial data if users table is empty.
 */

require_once __DIR__ . '/../config/app.php';
require_once __DIR__ . '/seed.php';

use SCMS\Config\Database;

function initializeSmartCampusDatabase(): array
{
    $log = [];
    $pdo = Database::connection();

    $schemaPath = __DIR__ . '/schema.sql';
    $sql = file_get_contents($schemaPath);
    if ($sql === false) {
        throw new RuntimeException('Unable to read database/schema.sql');
    }

    // Strip CREATE DATABASE and USE statements so managed cloud MySQL DBs work with any DB_NAME
    $sql = preg_replace('/^\s*CREATE\s+DATABASE\b[^;]*;/mi', '', $sql) ?? $sql;
    $sql = preg_replace('/^\s*USE\s+`?[^`;]+`?\s*;/mi', '', $sql) ?? $sql;
    // Strip single-line SQL comments
    $sql = preg_replace('/^\s*--.*$/m', '', $sql) ?? $sql;

    $statements = array_filter(
        array_map('trim', explode(';', $sql)),
        static fn(string $s): bool => $s !== ''
    );

    foreach ($statements as $stmt) {
        $pdo->exec($stmt);
    }
    $log[] = 'Database schema verified/created in ' . env('DB_NAME', 'scms_db') . '.';

    $userCount = (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
    if ($userCount === 0) {
        $seedLogs = runSmartCampusSeed();
        $log = array_merge($log, $seedLogs);
    } else {
        $log[] = "Users table already populated ({$userCount} account(s)); skipping seed.";
    }

    return $log;
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    try {
        foreach (initializeSmartCampusDatabase() as $line) {
            echo '[OK] ' . $line . PHP_EOL;
        }
    } catch (Throwable $e) {
        fwrite(STDERR, '[ERROR] ' . $e->getMessage() . PHP_EOL);
        exit(1);
    }
}
