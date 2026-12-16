<?php
declare(strict_types=1);

use SCMS\Security\Auth;

$sideUser = Auth::user();
if (!$sideUser) {
    return;
}

$currentScript = str_replace('\\', '/', $_SERVER['SCRIPT_NAME'] ?? '');
$isActive = static function (string $needle) use ($currentScript): string {
    return str_ends_with($currentScript, $needle) ? 'active' : '';
};

$role = $sideUser['role'];
?>
<aside class="scms-sidebar" id="scmsSidebar">
    <div class="px-2 pb-3 mb-2 border-bottom border-white border-opacity-10">
        <div class="small text-white-50">Signed in as</div>
        <div class="fw-semibold text-white text-truncate"><?= e($sideUser['full_name']) ?></div>
        <div class="small text-info font-mono"><?= e($sideUser['identifier_code']) ?></div>
    </div>

    <ul class="nav flex-column">
        <?php if ($role === 'admin'): ?>
            <li class="nav-section-label">Administration</li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/admin/dashboard.php') ?>" href="<?= e(appUrl('/admin/dashboard.php')) ?>">
                    <i class="bi bi-speedometer2"></i> Overview &amp; Analytics
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/admin/users.php') ?>" href="<?= e(appUrl('/admin/users.php')) ?>">
                    <i class="bi bi-people"></i> Users &amp; Permissions
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/admin/departments.php') ?>" href="<?= e(appUrl('/admin/departments.php')) ?>">
                    <i class="bi bi-building"></i> Departments
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/admin/courses.php') ?>" href="<?= e(appUrl('/admin/courses.php')) ?>">
                    <i class="bi bi-journal-bookmark"></i> Courses
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/admin/academics.php') ?>" href="<?= e(appUrl('/admin/academics.php')) ?>">
                    <i class="bi bi-mortarboard"></i> Student Records &amp; Results
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/admin/announcements.php') ?>" href="<?= e(appUrl('/admin/announcements.php')) ?>">
                    <i class="bi bi-megaphone"></i> Announcements
                </a>
            </li>
            <li class="nav-section-label">Cybersecurity Center</li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/admin/security.php') ?>" href="<?= e(appUrl('/admin/security.php')) ?>">
                    <i class="bi bi-shield-lock"></i> Security &amp; Password Audit
                </a>
            </li>
        <?php elseif ($role === 'lecturer'): ?>
            <li class="nav-section-label">Lecturer Portal</li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/lecturer/dashboard.php') ?>" href="<?= e(appUrl('/lecturer/dashboard.php')) ?>">
                    <i class="bi bi-speedometer2"></i> Overview
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/lecturer/courses.php') ?>" href="<?= e(appUrl('/lecturer/courses.php')) ?>">
                    <i class="bi bi-journal-text"></i> Courses &amp; Students
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/lecturer/materials.php') ?>" href="<?= e(appUrl('/lecturer/materials.php')) ?>">
                    <i class="bi bi-cloud-arrow-up"></i> Course Materials
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/lecturer/attendance.php') ?>" href="<?= e(appUrl('/lecturer/attendance.php')) ?>">
                    <i class="bi bi-calendar-check"></i> Record Attendance
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/lecturer/results.php') ?>" href="<?= e(appUrl('/lecturer/results.php')) ?>">
                    <i class="bi bi-award"></i> Exam Results
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/lecturer/announcements.php') ?>" href="<?= e(appUrl('/lecturer/announcements.php')) ?>">
                    <i class="bi bi-megaphone"></i> Announcements
                </a>
            </li>
        <?php elseif ($role === 'student'): ?>
            <li class="nav-section-label">Student Portal</li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/student/dashboard.php') ?>" href="<?= e(appUrl('/student/dashboard.php')) ?>">
                    <i class="bi bi-speedometer2"></i> Overview
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/student/courses.php') ?>" href="<?= e(appUrl('/student/courses.php')) ?>">
                    <i class="bi bi-book"></i> Registered Courses
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/student/results.php') ?>" href="<?= e(appUrl('/student/results.php')) ?>">
                    <i class="bi bi-award"></i> Exam Results
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/student/attendance.php') ?>" href="<?= e(appUrl('/student/attendance.php')) ?>">
                    <i class="bi bi-calendar2-check"></i> Attendance
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/student/materials.php') ?>" href="<?= e(appUrl('/student/materials.php')) ?>">
                    <i class="bi bi-file-earmark-arrow-down"></i> Course Materials
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $isActive('/student/announcements.php') ?>" href="<?= e(appUrl('/student/announcements.php')) ?>">
                    <i class="bi bi-bell"></i> Announcements &amp; Alerts
                </a>
            </li>
        <?php endif; ?>

        <li class="nav-section-label">Account &amp; Biometrics</li>
        <li class="nav-item">
            <a class="nav-link <?= $isActive('/profile.php') ?>" href="<?= e(appUrl('/profile.php')) ?>">
                <i class="bi bi-fingerprint"></i> Profile &amp; Passkeys
            </a>
        </li>
    </ul>
</aside>
