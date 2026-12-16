<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\Auth;

$admin = Auth::requireRole('admin');
$pdo = Database::connection();

AuditLogger::logAudit(
    $pdo,
    (int) $admin['id'],
    'admin',
    'security.audit_viewed',
    'password_credentials',
    null,
    'Administrator accessed the Password Security & Threat Audit dashboard.',
    'info'
);

// Password Security Audit Query (NEVER retrieves plaintext passwords or environment pepper)
$passwordAudits = $pdo->query(
    'SELECT u.id, u.full_name, u.email, u.role, u.identifier_code, u.status, u.created_at, u.failed_login_attempts, u.locked_until,
            pc.algorithm, pc.salt, pc.password_hash, pc.pepper_version, pc.hash_params, pc.password_changed_at,
            (SELECT COUNT(*) FROM webauthn_credentials wc WHERE wc.user_id = u.id) AS passkey_count
     FROM users u
     INNER JOIN password_credentials pc ON pc.user_id = u.id
     ORDER BY u.id DESC'
)->fetchAll();

// Login History & Suspicious Activity
$loginHistory = $pdo->query(
    'SELECT lh.*, u.full_name, u.role
     FROM login_history lh
     LEFT JOIN users u ON u.id = lh.user_id
     ORDER BY lh.id DESC LIMIT 120'
)->fetchAll();

$failedLogins = array_filter($loginHistory, static fn(array $r): bool => $r['status'] !== 'success');
$suspiciousLogins = array_filter($loginHistory, static fn(array $r): bool => (int) $r['is_suspicious'] === 1);

// Audit Logs
$auditLogs = $pdo->query(
    'SELECT a.*, u.full_name, u.email
     FROM audit_logs a
     LEFT JOIN users u ON u.id = a.actor_user_id
     ORDER BY a.id DESC LIMIT 120'
)->fetchAll();

$pepperConfigured = strlen(env('PASSWORD_PEPPER', '')) >= 32;

$useDashboardLayout = true;
$pageTitle = 'Security & Password Audit';
include __DIR__ . '/../includes/header.php';
?>
<div class="scms-shell">
    <?php include __DIR__ . '/../includes/sidebar.php'; ?>
    <main class="scms-main">
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
            <div>
                <h1 class="h3 fw-bold mb-1"><i class="bi bi-shield-lock-fill text-primary me-2"></i>Cybersecurity &amp; Password Auditing Center</h1>
                <p class="text-muted small mb-0">Protected administrator-only auditing of Argon2id hashes, per-user CSPRNG salts, login anomalies, and system audit logs.</p>
            </div>
            <span class="badge bg-success-subtle text-success border border-success-subtle px-3 py-2">
                <i class="bi bi-key me-1"></i> Pepper: <?= $pepperConfigured ? 'Active in ENV (' . e(env('PEPPER_VERSION', 'v1')) . ' - Redacted)' : 'Missing' ?>
            </span>
        </div>

        <div class="alert alert-info small d-flex align-items-center gap-2 mb-4">
            <i class="bi bi-lock-fill fs-5"></i>
            <div>
                <strong>Zero-Plaintext Guarantee:</strong> Original user passwords are never stored, and the secret server-side pepper is isolated in environment variables outside the database and never exposed in this dashboard.
            </div>
        </div>

        <!-- Summary Cards -->
        <div class="row g-3 mb-4">
            <div class="col-md-3">
                <div class="stat-card">
                    <div class="text-muted small fw-semibold">Audited Accounts</div>
                    <div class="h3 fw-bold mb-0 mt-1"><?= count($passwordAudits) ?></div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="stat-card">
                    <div class="text-muted small fw-semibold">Failed Attempts (Recent)</div>
                    <div class="h3 fw-bold mb-0 mt-1 text-danger"><?= count($failedLogins) ?></div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="stat-card">
                    <div class="text-muted small fw-semibold">Suspicious Events</div>
                    <div class="h3 fw-bold mb-0 mt-1 text-warning"><?= count($suspiciousLogins) ?></div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="stat-card">
                    <div class="text-muted small fw-semibold">Audit Log Entries</div>
                    <div class="h3 fw-bold mb-0 mt-1"><?= count($auditLogs) ?></div>
                </div>
            </div>
        </div>

        <ul class="nav nav-tabs mb-3" role="tablist">
            <li class="nav-item"><button class="nav-link active" data-bs-toggle="tab" data-bs-target="#tabPwAudit" type="button">Password Security Audit</button></li>
            <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tabLoginMonitor" type="button">Login Activity &amp; Failures</button></li>
            <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tabSuspicious" type="button">Suspicious Activity (<?= count($suspiciousLogins) ?>)</button></li>
            <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tabAuditLogs" type="button">System Audit Logs</button></li>
        </ul>

        <div class="tab-content">
            <!-- Password Security Audit -->
            <div class="tab-pane fade show active" id="tabPwAudit">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Registered Users &amp; Cryptographic Credential Audit</h5>
                    <div class="table-responsive">
                        <table class="table table-hover align-middle">
                            <thead>
                                <tr>
                                    <th>User &amp; Role</th>
                                    <th>Email Address</th>
                                    <th>Algorithm &amp; Params</th>
                                    <th>Per-User CSPRNG Salt</th>
                                    <th>Stored Password Hash</th>
                                    <th>Passkeys</th>
                                    <th>Created / Rotated (UTC)</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($passwordAudits as $pa): ?>
                                    <tr>
                                        <td>
                                            <div class="fw-semibold"><?= e($pa['full_name']) ?></div>
                                            <span class="badge bg-secondary text-uppercase" style="font-size: 0.68rem;"><?= e($pa['role']) ?></span>
                                            <span class="small font-mono text-muted"><?= e($pa['identifier_code']) ?></span>
                                        </td>
                                        <td class="small"><?= e($pa['email']) ?></td>
                                        <td>
                                            <span class="badge bg-success-subtle text-success border border-success-subtle font-mono"><?= e(strtoupper($pa['algorithm'])) ?></span>
                                            <div class="text-muted font-mono" style="font-size: 0.7rem;"><?= e($pa['hash_params']) ?></div>
                                            <div class="text-muted" style="font-size: 0.7rem;">Pepper: <?= e($pa['pepper_version']) ?> (ENV Protected)</div>
                                        </td>
                                        <td>
                                            <code class="hash-preview" title="<?= e($pa['salt']) ?>"><?= e($pa['salt']) ?></code>
                                        </td>
                                        <td>
                                            <code class="hash-preview" title="<?= e($pa['password_hash']) ?>"><?= e($pa['password_hash']) ?></code>
                                        </td>
                                        <td>
                                            <span class="badge bg-primary-subtle text-primary"><?= (int)$pa['passkey_count'] ?></span>
                                        </td>
                                        <td class="small text-muted">
                                            <div>Created: <?= e(date('Y-m-d H:i', strtotime($pa['created_at']))) ?></div>
                                            <div>Changed: <?= e(date('Y-m-d H:i', strtotime($pa['password_changed_at']))) ?></div>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- Login History -->
            <div class="tab-pane fade" id="tabLoginMonitor">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Authentication &amp; Failed Login Attempts</h5>
                    <div class="table-responsive">
                        <table class="table table-sm table-hover align-middle">
                            <thead>
                                <tr>
                                    <th>Time (UTC)</th>
                                    <th>Email Attempted</th>
                                    <th>Method</th>
                                    <th>Status</th>
                                    <th>IP Address</th>
                                    <th>Details</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($loginHistory as $lh): ?>
                                    <?php
                                    $stBadge = $lh['status'] === 'success' ? 'bg-success' : ($lh['status'] === 'locked_out' ? 'bg-danger' : 'bg-warning text-dark');
                                    ?>
                                    <tr class="<?= (int)$lh['is_suspicious'] === 1 ? 'table-warning' : '' ?>">
                                        <td class="small text-nowrap"><?= e(date('Y-m-d H:i:s', strtotime($lh['created_at']))) ?></td>
                                        <td class="small fw-semibold"><?= e($lh['email_attempted']) ?></td>
                                        <td class="small font-mono"><?= e($lh['auth_method']) ?></td>
                                        <td>
                                            <span class="badge <?= $stBadge ?>"><?= e($lh['status']) ?></span>
                                            <?php if ((int)$lh['is_suspicious'] === 1): ?>
                                                <span class="badge bg-danger">SUSPICIOUS</span>
                                            <?php endif; ?>
                                        </td>
                                        <td class="small font-mono"><?= e($lh['ip_address']) ?></td>
                                        <td class="small text-muted"><?= e($lh['failure_reason'] ?: 'Verified') ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- Suspicious Activity -->
            <div class="tab-pane fade" id="tabSuspicious">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3 text-danger">Flagged Suspicious Login Events</h5>
                    <?php if (empty($suspiciousLogins)): ?>
                        <div class="alert alert-success small mb-0">No suspicious authentication events flagged.</div>
                    <?php else: ?>
                        <div class="table-responsive">
                            <table class="table table-sm align-middle">
                                <thead>
                                    <tr>
                                        <th>Time (UTC)</th>
                                        <th>Email</th>
                                        <th>Status</th>
                                        <th>IP Address</th>
                                        <th>Reason / Anomaly</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($suspiciousLogins as $sl): ?>
                                        <tr>
                                            <td class="small"><?= e($sl['created_at']) ?></td>
                                            <td class="small fw-semibold"><?= e($sl['email_attempted']) ?></td>
                                            <td><span class="badge bg-danger"><?= e($sl['status']) ?></span></td>
                                            <td class="font-mono small"><?= e($sl['ip_address']) ?></td>
                                            <td class="small"><?= e($sl['failure_reason'] ?: 'IP anomaly or repeated failures') ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </div>
            </div>

            <!-- Audit Logs -->
            <div class="tab-pane fade" id="tabAuditLogs">
                <div class="scms-card p-4">
                    <h5 class="fw-bold mb-3">Immutable System Audit Trail</h5>
                    <div class="table-responsive">
                        <table class="table table-sm table-hover align-middle">
                            <thead>
                                <tr>
                                    <th>Time (UTC)</th>
                                    <th>Severity</th>
                                    <th>Actor</th>
                                    <th>Action</th>
                                    <th>Description</th>
                                    <th>IP</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($auditLogs as $al): ?>
                                    <tr>
                                        <td class="small text-nowrap"><?= e(date('Y-m-d H:i:s', strtotime($al['created_at']))) ?></td>
                                        <td>
                                            <span class="badge <?= $al['severity'] === 'critical' ? 'bg-danger' : ($al['severity'] === 'warning' ? 'bg-warning text-dark' : 'bg-info text-dark') ?>">
                                                <?= e($al['severity']) ?>
                                            </span>
                                        </td>
                                        <td class="small"><?= e($al['email'] ?? $al['actor_role']) ?></td>
                                        <td class="font-mono small"><?= e($al['action']) ?></td>
                                        <td class="small text-muted"><?= e($al['description']) ?></td>
                                        <td class="font-mono small"><?= e($al['ip_address']) ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </main>
</div>
<?php include __DIR__ . '/../includes/footer.php'; ?>
