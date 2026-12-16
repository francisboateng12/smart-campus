<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

use SCMS\Config\Database;
use SCMS\Security\AuditLogger;
use SCMS\Security\PasswordHasher;

function runSmartCampusSeed(): array
{
    $messages = [];
    $pdo = Database::connection();

    // 1. Seed Departments
    $departments = [
        ['CSC', 'Computer Science', 'Faculty of Computing & Mathematical Sciences', 'Prof. Kwame Mensah', 'Core computer science, algorithms, AI, software engineering, and distributed systems.'],
        ['IFT', 'Information Technology', 'Faculty of Computing & Mathematical Sciences', 'Dr. Abena Osei', 'Enterprise systems, cloud infrastructure, database administration, and IT governance.'],
        ['CYB', 'Cybersecurity & Digital Forensics', 'Faculty of Computing & Mathematical Sciences', 'Dr. Daniel Asare', 'Applied cryptography, network defence, penetration testing, and digital forensics.'],
        ['BIS', 'Business Information Systems', 'Faculty of Management & Technology', 'Dr. Grace Owusu', 'Enterprise resource planning, business analytics, and digital transformation.'],
    ];

    $deptStmt = $pdo->prepare(
        'INSERT INTO departments (code, name, faculty, head_of_department, description)
         VALUES (?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE name = VALUES(name), faculty = VALUES(faculty), head_of_department = VALUES(head_of_department)'
    );
    foreach ($departments as $dept) {
        $deptStmt->execute($dept);
    }
    $messages[] = 'Seeded 4 academic departments.';

    $deptIds = [];
    foreach ($pdo->query('SELECT id, code FROM departments')->fetchAll() as $row) {
        $deptIds[$row['code']] = (int) $row['id'];
    }

    // 2. Seed RBAC Permissions Matrix
    $permissions = [
        ['admin', 'manage_users', 'Manage student & lecturer accounts', 1],
        ['admin', 'manage_departments', 'Create & manage departments', 1],
        ['admin', 'manage_courses', 'Create & assign courses', 1],
        ['admin', 'view_password_audit', 'Audit password hashing algorithms & hashes', 1],
        ['admin', 'view_security_logs', 'Monitor login history & audit logs', 1],
        ['admin', 'manage_announcements', 'Publish campus-wide announcements', 1],
        ['lecturer', 'upload_materials', 'Upload lecture notes & course materials', 1],
        ['lecturer', 'record_attendance', 'Record & update student attendance', 1],
        ['lecturer', 'upload_results', 'Upload & publish examination results', 1],
        ['lecturer', 'send_announcements', 'Send course & department announcements', 1],
        ['student', 'enrol_courses', 'Enrol in academic courses', 1],
        ['student', 'view_results', 'View published examination results', 1],
        ['student', 'download_materials', 'Download course materials', 1],
        ['student', 'view_attendance', 'View personal attendance records', 1],
    ];
    $permStmt = $pdo->prepare(
        'INSERT IGNORE INTO role_permissions (role, permission_key, permission_label, is_enabled) VALUES (?, ?, ?, ?)'
    );
    foreach ($permissions as $p) {
        $permStmt->execute($p);
    }
    $messages[] = 'Seeded RBAC role permission matrix.';

    // 3. Seed Initial Administrator from Environment Variables (NEVER hardcoded)
    $adminEmail = strtolower(trim(env('ADMIN_EMAIL', 'francisboateng2004@icloud.com')));
    $adminPass = env('ADMIN_INITIAL_PASSWORD', '');
    $adminName = env('ADMIN_FULL_NAME', 'Francis Boateng');

    if ($adminPass === '' || str_starts_with($adminPass, 'REPLACE_WITH_')) {
        throw new RuntimeException('ADMIN_INITIAL_PASSWORD must be configured in .env before seeding the administrator account.');
    }

    $existingAdmin = $pdo->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
    $existingAdmin->execute([$adminEmail]);
    $adminId = $existingAdmin->fetchColumn();

    if (!$adminId) {
        $pdo->beginTransaction();
        try {
            $insAdmin = $pdo->prepare(
                "INSERT INTO users (role, full_name, email, phone, identifier_code, department_id, programme, status, email_verified_at)
                 VALUES ('admin', ?, ?, '+233-20-000-0001', 'ADM-2026-001', ?, 'System Administration & Security', 'active', UTC_TIMESTAMP())"
            );
            $insAdmin->execute([$adminName, $adminEmail, $deptIds['CSC'] ?? null]);
            $adminId = (int) $pdo->lastInsertId();

            $cred = PasswordHasher::createCredential($adminPass);
            $insCred = $pdo->prepare(
                'INSERT INTO password_credentials (user_id, algorithm, salt, password_hash, pepper_version, hash_params)
                 VALUES (?, ?, ?, ?, ?, ?)'
            );
            $insCred->execute([
                $adminId,
                $cred['algorithm'],
                $cred['salt'],
                $cred['password_hash'],
                $cred['pepper_version'],
                $cred['hash_params'],
            ]);

            AuditLogger::logAudit(
                $pdo,
                $adminId,
                'admin',
                'system.seed_admin',
                'user',
                (string) $adminId,
                "Initial administrator account provisioned for {$adminEmail} with Argon2id + Salt + Pepper.",
                'info'
            );
            $pdo->commit();
            $messages[] = "Created initial Administrator account ({$adminEmail}) using .env password.";
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    } else {
        $adminId = (int) $adminId;
        $messages[] = "Administrator account ({$adminEmail}) already exists (ID {$adminId}).";
    }

    // 4. Seed Initial Academic Courses (with NULL lecturer until lecturers register or are assigned)
    $courses = [
        ['CSC401', 'Distributed Systems & Cloud Computing', 'Consensus algorithms, microservices, and fault-tolerant architectures.', $deptIds['CSC'], 3, 'Semester 1', '2026/2027', 400],
        ['CSC405', 'Artificial Intelligence & Machine Learning', 'Search, probabilistic reasoning, neural networks, and model evaluation.', $deptIds['CSC'], 3, 'Semester 1', '2026/2027', 400],
        ['IFT302', 'Enterprise Database Systems', 'Query optimization, replication, ACID transactions, and security.', $deptIds['IFT'], 3, 'Semester 1', '2026/2027', 300],
        ['IFT410', 'Cloud Infrastructure & DevOps', 'Container orchestration, CI/CD pipelines, and observability.', $deptIds['IFT'], 3, 'Semester 1', '2026/2027', 400],
        ['CYB401', 'Applied Cryptography & Web Security', 'Argon2id, WebAuthn FIDO2, TLS, RBAC, and zero-trust web architectures.', $deptIds['CYB'], 3, 'Semester 1', '2026/2027', 400],
        ['BIS304', 'IT Governance & Enterprise Analytics', 'COBIT, risk frameworks, and executive decision support systems.', $deptIds['BIS'], 3, 'Semester 1', '2026/2027', 300],
    ];

    $courseStmt = $pdo->prepare(
        'INSERT IGNORE INTO courses (code, title, description, department_id, credit_units, semester, academic_year, level_year)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    );
    foreach ($courses as $c) {
        $courseStmt->execute($c);
    }
    $messages[] = 'Seeded 6 core academic courses.';

    // 5. Seed Initial Campus Announcement if none exist
    $annCount = (int) $pdo->query('SELECT COUNT(*) FROM announcements')->fetchColumn();
    if ($annCount === 0) {
        $annStmt = $pdo->prepare(
            "INSERT INTO announcements (author_id, target_role, title, content, priority, is_pinned)
             VALUES (?, 'all', ?, ?, 'important', 1)"
        );
        $annStmt->execute([
            $adminId,
            'Welcome to Smart Campus Management System (2026/2027 Academic Session)',
            'Course registration and biometric passkey enrollment (Fingerprint / Face ID / Windows Hello) are now active for all students and lecturers. Please enable a Passkey in your Profile after completing Email 2FA.',
        ]);
        $messages[] = 'Seeded initial campus welcome announcement.';
    }

    return $messages;
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    try {
        $out = runSmartCampusSeed();
        foreach ($out as $line) {
            echo '[OK] ' . $line . PHP_EOL;
        }
    } catch (Throwable $e) {
        fwrite(STDERR, '[ERROR] ' . $e->getMessage() . PHP_EOL);
        exit(1);
    }
}
