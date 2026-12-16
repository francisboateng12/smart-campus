<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';

use SCMS\Config\Database;

$checks = [];
$checks['PHP Version >= 8.0'] = version_compare(PHP_VERSION, '8.0.0', '>=') ? 'OK (' . PHP_VERSION . ')' : 'FAIL (' . PHP_VERSION . ')';
$checks['PDO MySQL Extension'] = extension_loaded('pdo_mysql') ? 'OK' : 'MISSING';
$checks['OpenSSL Extension (WebAuthn)'] = extension_loaded('openssl') ? 'OK' : 'MISSING';
$checks['Argon2id Password Hashing'] = defined('PASSWORD_ARGON2ID') ? 'OK' : 'FALLBACK (bcrypt)';
$checks['.env File Present'] = is_file(SCMS_ROOT . '/.env') ? 'OK' : 'MISSING (Copy .env.example to .env)';
$checks['PASSWORD_PEPPER Configured'] = strlen(env('PASSWORD_PEPPER', '')) >= 32 ? 'OK (Configured)' : 'MISSING / TOO SHORT';
$checks['ADMIN_INITIAL_PASSWORD Configured'] = (env('ADMIN_INITIAL_PASSWORD', '') !== '' && !str_starts_with(env('ADMIN_INITIAL_PASSWORD', ''), 'REPLACE_WITH_')) ? 'OK (Configured)' : 'MISSING';

$dbStatus = 'FAIL';
$tablesCount = 0;
try {
    $pdo = Database::connection();
    $tablesCount = count($pdo->query('SHOW TABLES')->fetchAll());
    $dbStatus = "OK ({$tablesCount} tables)";
} catch (Throwable $e) {
    $dbStatus = 'FAIL: ' . $e->getMessage();
}
$checks['MySQL Database Connection'] = $dbStatus;

$pageTitle = 'SCMS Environment & XAMPP Diagnostics';
include __DIR__ . '/includes/header.php';
?>
<div class="container py-5" style="max-width: 780px;">
    <div class="scms-card p-4">
        <h1 class="h4 fw-bold mb-1"><i class="bi bi-wrench-adjustable-circle text-primary me-2"></i>SCMS Installation &amp; Environment Check</h1>
        <p class="text-muted small mb-4">Verify XAMPP PHP extensions, environment configuration, and MySQL schema readiness.</p>

        <div class="list-group mb-4">
            <?php foreach ($checks as $label => $result): ?>
                <?php $ok = str_starts_with($result, 'OK'); ?>
                <div class="list-group-item d-flex justify-content-between align-items-center">
                    <span class="fw-semibold small"><?= e($label) ?></span>
                    <span class="badge <?= $ok ? 'bg-success' : 'bg-danger' ?>"><?= e($result) ?></span>
                </div>
            <?php endforeach; ?>
        </div>

        <div class="alert alert-light border small mb-0">
            <strong>Next Steps:</strong> If all checks are green, visit the <a href="<?= e(appUrl('/index.php')) ?>">Homepage</a> or <a href="<?= e(appUrl('/login.php')) ?>">Login Portal</a>.
            Remember to keep <code>.env</code> private and never commit it to version control.
        </div>
    </div>
</div>
<?php include __DIR__ . '/includes/footer.php'; ?>
