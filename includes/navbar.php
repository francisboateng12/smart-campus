<?php
declare(strict_types=1);

use SCMS\Config\Database;
use SCMS\Security\Auth;
use SCMS\Security\Csrf;
use SCMS\Services\NotificationService;

$currentUser = Auth::user();
$unreadNotifications = 0;
$recentNotifications = [];
if ($currentUser !== null) {
    try {
        $pdoNav = Database::connection();
        $unreadNotifications = NotificationService::unreadCount($pdoNav, (int) $currentUser['id']);
        $nStmt = $pdoNav->prepare('SELECT id, title, message, category, is_read, created_at FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 5');
        $nStmt->execute([(int) $currentUser['id']]);
        $recentNotifications = $nStmt->fetchAll();
    } catch (Throwable) {
        $unreadNotifications = 0;
    }
}
?>
<nav class="navbar navbar-expand-lg navbar-dark scms-navbar sticky-top">
    <div class="container-fluid px-3 px-lg-4">
        <?php if ($currentUser !== null && !empty($useDashboardLayout)): ?>
            <button class="btn btn-outline-light btn-sm d-lg-none me-2" id="sidebarToggleBtn" type="button" aria-label="Toggle Menu">
                <i class="bi bi-list fs-5"></i>
            </button>
        <?php endif; ?>

        <a class="navbar-brand d-flex align-items-center gap-2 fw-bold" href="<?= e(appUrl('/index.php')) ?>">
            <span class="scms-brand-badge"><i class="bi bi-mortarboard-fill"></i></span>
            <span>
                <span class="d-block lh-1">SCMS</span>
                <small class="text-white-50 fw-normal" style="font-size: 0.68rem;">Smart Campus</small>
            </span>
        </a>

        <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#scmsNavbarCollapse">
            <span class="navbar-toggler-icon"></span>
        </button>

        <div class="collapse navbar-collapse" id="scmsNavbarCollapse">
            <ul class="navbar-nav me-auto mb-2 mb-lg-0 ms-lg-3">
                <li class="nav-item">
                    <a class="nav-link" href="<?= e(appUrl('/index.php')) ?>"><i class="bi bi-house-door me-1"></i>Home</a>
                </li>
                <?php if ($currentUser === null): ?>
                    <li class="nav-item">
                        <a class="nav-link" href="<?= e(appUrl('/index.php#features')) ?>">Modules</a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link" href="<?= e(appUrl('/index.php#security')) ?>">Security</a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link" href="<?= e(appUrl('/index.php#announcements')) ?>">Announcements</a>
                    </li>
                <?php else: ?>
                    <li class="nav-item">
                        <a class="nav-link" href="<?= e(appUrl(Auth::dashboardPathForRole($currentUser['role']))) ?>">
                            <i class="bi bi-speedometer2 me-1"></i>My Dashboard
                        </a>
                    </li>
                <?php endif; ?>
            </ul>

            <div class="d-flex align-items-center gap-2 gap-lg-3">
                <?php if ($currentUser === null): ?>
                    <a href="<?= e(appUrl('/login.php')) ?>" class="btn btn-outline-light btn-sm px-3">
                        <i class="bi bi-box-arrow-in-right me-1"></i>Login
                    </a>
                    <a href="<?= e(appUrl('/register.php')) ?>" class="btn btn-warning btn-sm fw-semibold px-3">
                        <i class="bi bi-person-plus me-1"></i>Register
                    </a>
                <?php else: ?>
                    <!-- Notifications Dropdown -->
                    <div class="dropdown">
                        <button class="btn btn-outline-light btn-sm position-relative" type="button" data-bs-toggle="dropdown" aria-expanded="false" title="Notifications">
                            <i class="bi bi-bell"></i>
                            <?php if ($unreadNotifications > 0): ?>
                                <span class="position-absolute top-0 start-100 translate-middle badge rounded-pill bg-danger" id="navUnreadBadge">
                                    <?= $unreadNotifications > 99 ? '99+' : $unreadNotifications ?>
                                </span>
                            <?php endif; ?>
                        </button>
                        <div class="dropdown-menu dropdown-menu-end shadow-lg p-0" style="width: 320px;">
                            <div class="px-3 py-2 border-bottom d-flex justify-content-between align-items-center bg-light">
                                <strong class="small">Notifications</strong>
                                <button type="button" class="btn btn-link btn-sm p-0 text-decoration-none" id="markAllReadBtn">Mark all read</button>
                            </div>
                            <div class="list-group list-group-flush" style="max-height: 280px; overflow-y: auto;">
                                <?php if (empty($recentNotifications)): ?>
                                    <div class="p-3 text-center text-muted small">No notifications yet.</div>
                                <?php else: ?>
                                    <?php foreach ($recentNotifications as $notif): ?>
                                        <div class="list-group-item <?= (int)$notif['is_read'] === 0 ? 'bg-primary bg-opacity-10' : '' ?>">
                                            <div class="d-flex justify-content-between">
                                                <strong class="small"><?= e($notif['title']) ?></strong>
                                                <small class="text-muted"><?= e(date('M d', strtotime($notif['created_at']))) ?></small>
                                            </div>
                                            <div class="small text-muted text-truncate"><?= e($notif['message']) ?></div>
                                        </div>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>

                    <!-- User Menu -->
                    <div class="dropdown">
                        <button class="btn btn-link text-white text-decoration-none dropdown-toggle d-flex align-items-center gap-2 p-1" type="button" data-bs-toggle="dropdown">
                            <?php if (!empty($currentUser['avatar_path'])): ?>
                                <img src="<?= e(appUrl('/' . ltrim($currentUser['avatar_path'], '/'))) ?>" alt="Avatar" class="avatar-circle">
                            <?php else: ?>
                                <?php
                                $parts = preg_split('/\s+/', trim($currentUser['full_name']));
                                $initials = strtoupper(substr($parts[0] ?? 'U', 0, 1) . substr($parts[1] ?? '', 0, 1));
                                ?>
                                <span class="avatar-initials"><?= e($initials) ?></span>
                            <?php endif; ?>
                            <span class="text-start d-none d-md-inline">
                                <span class="d-block small fw-semibold lh-1"><?= e($currentUser['full_name']) ?></span>
                                <span class="badge bg-info text-dark text-uppercase mt-1" style="font-size: 0.62rem;"><?= e($currentUser['role']) ?></span>
                            </span>
                        </button>
                        <ul class="dropdown-menu dropdown-menu-end shadow">
                            <li class="px-3 py-2 border-bottom">
                                <div class="small fw-semibold"><?= e($currentUser['full_name']) ?></div>
                                <div class="small text-muted"><?= e($currentUser['email']) ?></div>
                            </li>
                            <li>
                                <a class="dropdown-item" href="<?= e(appUrl('/profile.php')) ?>">
                                    <i class="bi bi-person-gear me-2"></i>Profile &amp; Biometrics
                                </a>
                            </li>
                            <li>
                                <a class="dropdown-item" href="<?= e(appUrl(Auth::dashboardPathForRole($currentUser['role']))) ?>">
                                    <i class="bi bi-speedometer2 me-2"></i>Dashboard
                                </a>
                            </li>
                            <li><hr class="dropdown-divider"></li>
                            <li>
                                <form method="POST" action="<?= e(appUrl('/logout.php')) ?>" class="m-0">
                                    <?= Csrf::field() ?>
                                    <button type="submit" class="dropdown-item text-danger">
                                        <i class="bi bi-box-arrow-right me-2"></i>Sign Out
                                    </button>
                                </form>
                            </li>
                        </ul>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</nav>
