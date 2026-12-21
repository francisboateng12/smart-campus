-- Smart Campus Management System (SCMS) - Complete MySQL Schema
-- Engine: InnoDB | Charset: utf8mb4_unicode_ci

CREATE DATABASE IF NOT EXISTS `scms_db`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `scms_db`;

SET FOREIGN_KEY_CHECKS = 0;

-- 1. Departments
CREATE TABLE IF NOT EXISTS `departments` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `code` VARCHAR(20) NOT NULL,
    `name` VARCHAR(150) NOT NULL,
    `faculty` VARCHAR(150) NOT NULL DEFAULT 'Faculty of Computing & Engineering',
    `head_of_department` VARCHAR(120) NULL,
    `description` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_departments_code` (`code`),
    UNIQUE KEY `uq_departments_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Users (Core Identity & RBAC Account)
CREATE TABLE IF NOT EXISTS `users` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `role` ENUM('admin', 'lecturer', 'student') NOT NULL,
    `full_name` VARCHAR(150) NOT NULL,
    `email` VARCHAR(191) NOT NULL,
    `phone` VARCHAR(30) NOT NULL,
    `identifier_code` VARCHAR(50) NOT NULL COMMENT 'Student ID, Lecturer ID, or Admin ID',
    `department_id` INT UNSIGNED NULL,
    `programme` VARCHAR(150) NULL,
    `avatar_path` VARCHAR(255) NULL,
    `bio` TEXT NULL,
    `status` ENUM('active', 'suspended', 'pending') NOT NULL DEFAULT 'active',
    `email_verified_at` DATETIME NULL,
    `failed_login_attempts` INT UNSIGNED NOT NULL DEFAULT 0,
    `locked_until` DATETIME NULL,
    `last_login_at` DATETIME NULL,
    `last_login_ip` VARCHAR(45) NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_users_email` (`email`),
    UNIQUE KEY `uq_users_identifier` (`identifier_code`),
    KEY `idx_users_role` (`role`),
    KEY `idx_users_status` (`status`),
    KEY `idx_users_department` (`department_id`),
    CONSTRAINT `fk_users_department`
        FOREIGN KEY (`department_id`) REFERENCES `departments` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Password Credentials (Per-User CSPRNG Salt + Argon2id + Pepper Version)
CREATE TABLE IF NOT EXISTS `password_credentials` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `algorithm` VARCHAR(32) NOT NULL DEFAULT 'argon2id',
    `salt` VARCHAR(128) NOT NULL COMMENT 'Unique 32-byte cryptographically random hex salt',
    `password_hash` VARCHAR(255) NOT NULL COMMENT 'Argon2id hash of HMAC(pepper, salt|password)',
    `pepper_version` VARCHAR(16) NOT NULL DEFAULT 'v1',
    `hash_params` VARCHAR(255) NOT NULL DEFAULT 'memory=65536,time=4,threads=1',
    `password_changed_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_password_credentials_user` (`user_id`),
    CONSTRAINT `fk_password_credentials_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Students Profile Extension
CREATE TABLE IF NOT EXISTS `students` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `student_number` VARCHAR(50) NOT NULL,
    `department_id` INT UNSIGNED NOT NULL,
    `programme` VARCHAR(150) NOT NULL,
    `level_year` SMALLINT UNSIGNED NOT NULL DEFAULT 100 COMMENT '100, 200, 300, 400',
    `admission_year` SMALLINT UNSIGNED NOT NULL DEFAULT 2026,
    `advisor_name` VARCHAR(120) NULL,
    `academic_status` ENUM('good_standing', 'probation', 'graduated', 'deferred') NOT NULL DEFAULT 'good_standing',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_students_user` (`user_id`),
    UNIQUE KEY `uq_students_number` (`student_number`),
    KEY `idx_students_dept` (`department_id`),
    CONSTRAINT `fk_students_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_students_department`
        FOREIGN KEY (`department_id`) REFERENCES `departments` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Lecturers Profile Extension
CREATE TABLE IF NOT EXISTS `lecturers` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `staff_number` VARCHAR(50) NOT NULL,
    `department_id` INT UNSIGNED NOT NULL,
    `title` VARCHAR(50) NOT NULL DEFAULT 'Lecturer',
    `specialization` VARCHAR(150) NULL,
    `office_location` VARCHAR(100) NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_lecturers_user` (`user_id`),
    UNIQUE KEY `uq_lecturers_staff` (`staff_number`),
    KEY `idx_lecturers_dept` (`department_id`),
    CONSTRAINT `fk_lecturers_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_lecturers_department`
        FOREIGN KEY (`department_id`) REFERENCES `departments` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Courses
CREATE TABLE IF NOT EXISTS `courses` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `code` VARCHAR(24) NOT NULL,
    `title` VARCHAR(180) NOT NULL,
    `description` TEXT NULL,
    `department_id` INT UNSIGNED NOT NULL,
    `lecturer_id` BIGINT UNSIGNED NULL,
    `credit_units` TINYINT UNSIGNED NOT NULL DEFAULT 3,
    `semester` ENUM('Semester 1', 'Semester 2', 'Summer') NOT NULL DEFAULT 'Semester 1',
    `academic_year` VARCHAR(20) NOT NULL DEFAULT '2026/2027',
    `level_year` SMALLINT UNSIGNED NOT NULL DEFAULT 100,
    `status` ENUM('active', 'archived') NOT NULL DEFAULT 'active',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_courses_code` (`code`),
    KEY `idx_courses_dept` (`department_id`),
    KEY `idx_courses_lecturer` (`lecturer_id`),
    CONSTRAINT `fk_courses_department`
        FOREIGN KEY (`department_id`) REFERENCES `departments` (`id`)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT `fk_courses_lecturer`
        FOREIGN KEY (`lecturer_id`) REFERENCES `lecturers` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Enrolments
CREATE TABLE IF NOT EXISTS `enrolments` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `student_id` BIGINT UNSIGNED NOT NULL,
    `course_id` INT UNSIGNED NOT NULL,
    `semester` VARCHAR(20) NOT NULL DEFAULT 'Semester 1',
    `academic_year` VARCHAR(20) NOT NULL DEFAULT '2026/2027',
    `status` ENUM('enrolled', 'completed', 'dropped') NOT NULL DEFAULT 'enrolled',
    `enrolled_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_enrolment_unique` (`student_id`, `course_id`, `academic_year`, `semester`),
    KEY `idx_enrolments_course` (`course_id`),
    CONSTRAINT `fk_enrolments_student`
        FOREIGN KEY (`student_id`) REFERENCES `students` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_enrolments_course`
        FOREIGN KEY (`course_id`) REFERENCES `courses` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Course Materials
CREATE TABLE IF NOT EXISTS `course_materials` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `course_id` INT UNSIGNED NOT NULL,
    `uploaded_by` BIGINT UNSIGNED NOT NULL,
    `title` VARCHAR(180) NOT NULL,
    `description` TEXT NULL,
    `original_filename` VARCHAR(255) NOT NULL,
    `stored_filename` VARCHAR(255) NOT NULL,
    `file_size` INT UNSIGNED NOT NULL,
    `mime_type` VARCHAR(120) NOT NULL,
    `download_count` INT UNSIGNED NOT NULL DEFAULT 0,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_materials_course` (`course_id`),
    CONSTRAINT `fk_materials_course`
        FOREIGN KEY (`course_id`) REFERENCES `courses` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_materials_uploader`
        FOREIGN KEY (`uploaded_by`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. Attendance
CREATE TABLE IF NOT EXISTS `attendance` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `course_id` INT UNSIGNED NOT NULL,
    `student_id` BIGINT UNSIGNED NOT NULL,
    `marked_by` BIGINT UNSIGNED NOT NULL,
    `session_date` DATE NOT NULL,
    `session_topic` VARCHAR(180) NULL,
    `status` ENUM('present', 'absent', 'late', 'excused') NOT NULL DEFAULT 'present',
    `remarks` VARCHAR(255) NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_attendance_session` (`course_id`, `student_id`, `session_date`),
    KEY `idx_attendance_student` (`student_id`),
    CONSTRAINT `fk_attendance_course`
        FOREIGN KEY (`course_id`) REFERENCES `courses` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_attendance_student`
        FOREIGN KEY (`student_id`) REFERENCES `students` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_attendance_marker`
        FOREIGN KEY (`marked_by`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. Examination Results
CREATE TABLE IF NOT EXISTS `results` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `course_id` INT UNSIGNED NOT NULL,
    `student_id` BIGINT UNSIGNED NOT NULL,
    `uploaded_by` BIGINT UNSIGNED NOT NULL,
    `semester` VARCHAR(20) NOT NULL DEFAULT 'Semester 1',
    `academic_year` VARCHAR(20) NOT NULL DEFAULT '2026/2027',
    `ca_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00 COMMENT 'Continuous Assessment (0-40)',
    `exam_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00 COMMENT 'Final Exam (0-60)',
    `total_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    `grade` VARCHAR(4) NOT NULL DEFAULT 'F',
    `grade_point` DECIMAL(3,2) NOT NULL DEFAULT 0.00,
    `remarks` VARCHAR(100) NULL,
    `published_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_results_student_course_term` (`course_id`, `student_id`, `academic_year`, `semester`),
    KEY `idx_results_student` (`student_id`),
    CONSTRAINT `fk_results_course`
        FOREIGN KEY (`course_id`) REFERENCES `courses` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_results_student`
        FOREIGN KEY (`student_id`) REFERENCES `students` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_results_uploader`
        FOREIGN KEY (`uploaded_by`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. Announcements
CREATE TABLE IF NOT EXISTS `announcements` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `author_id` BIGINT UNSIGNED NOT NULL,
    `department_id` INT UNSIGNED NULL,
    `course_id` INT UNSIGNED NULL,
    `target_role` ENUM('all', 'student', 'lecturer', 'admin') NOT NULL DEFAULT 'all',
    `title` VARCHAR(200) NOT NULL,
    `content` TEXT NOT NULL,
    `priority` ENUM('normal', 'important', 'urgent') NOT NULL DEFAULT 'normal',
    `is_pinned` TINYINT(1) NOT NULL DEFAULT 0,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_announcements_target` (`target_role`),
    KEY `idx_announcements_dept` (`department_id`),
    KEY `idx_announcements_course` (`course_id`),
    CONSTRAINT `fk_announcements_author`
        FOREIGN KEY (`author_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_announcements_department`
        FOREIGN KEY (`department_id`) REFERENCES `departments` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT `fk_announcements_course`
        FOREIGN KEY (`course_id`) REFERENCES `courses` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 12. Notifications
CREATE TABLE IF NOT EXISTS `notifications` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `title` VARCHAR(180) NOT NULL,
    `message` TEXT NOT NULL,
    `category` ENUM('security', 'academic', 'announcement', 'system') NOT NULL DEFAULT 'system',
    `link_url` VARCHAR(255) NULL,
    `is_read` TINYINT(1) NOT NULL DEFAULT 0,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_notifications_user_read` (`user_id`, `is_read`),
    CONSTRAINT `fk_notifications_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 13. Two-Factor Verification (Email OTP)
CREATE TABLE IF NOT EXISTS `two_factor_verifications` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `purpose` ENUM('login', 'password_reset', 'email_verify') NOT NULL DEFAULT 'login',
    `code_hash` VARCHAR(255) NOT NULL,
    `expires_at` DATETIME NOT NULL,
    `attempts` TINYINT UNSIGNED NOT NULL DEFAULT 0,
    `max_attempts` TINYINT UNSIGNED NOT NULL DEFAULT 5,
    `resend_available_at` DATETIME NOT NULL,
    `consumed_at` DATETIME NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_2fa_user_purpose` (`user_id`, `purpose`),
    KEY `idx_2fa_expires` (`expires_at`),
    CONSTRAINT `fk_2fa_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 14. Password Resets
CREATE TABLE IF NOT EXISTS `password_resets` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `token_hash` VARCHAR(128) NOT NULL,
    `otp_hash` VARCHAR(255) NOT NULL,
    `expires_at` DATETIME NOT NULL,
    `attempts` TINYINT UNSIGNED NOT NULL DEFAULT 0,
    `max_attempts` TINYINT UNSIGNED NOT NULL DEFAULT 5,
    `used_at` DATETIME NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_resets_user` (`user_id`),
    KEY `idx_resets_token` (`token_hash`),
    CONSTRAINT `fk_password_resets_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 15. WebAuthn Credentials (Public Keys Only - Never Raw Biometrics)
CREATE TABLE IF NOT EXISTS `webauthn_credentials` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `credential_id` VARCHAR(512) NOT NULL COMMENT 'Base64URL encoded credential ID',
    `public_key_pem` TEXT NOT NULL COMMENT 'X.509 SubjectPublicKeyInfo PEM',
    `public_key_cose` TEXT NOT NULL COMMENT 'Base64 encoded COSE key',
    `algorithm` SMALLINT NOT NULL DEFAULT -7 COMMENT '-7 ES256, -257 RS256',
    `sign_count` INT UNSIGNED NOT NULL DEFAULT 0,
    `aaguid` VARCHAR(64) NULL,
    `transports` VARCHAR(255) NULL,
    `device_name` VARCHAR(120) NOT NULL DEFAULT 'Biometric Passkey',
    `authenticator_type` VARCHAR(64) NOT NULL DEFAULT 'platform',
    `last_used_at` DATETIME NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_webauthn_credential_id` (`credential_id`(255)),
    KEY `idx_webauthn_user` (`user_id`),
    CONSTRAINT `fk_webauthn_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 16. Login History
CREATE TABLE IF NOT EXISTS `login_history` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NULL,
    `email_attempted` VARCHAR(191) NOT NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `user_agent` VARCHAR(255) NULL,
    `auth_method` ENUM('password_2fa', 'webauthn_passkey', 'password_reset') NOT NULL DEFAULT 'password_2fa',
    `status` ENUM('success', 'failed_credentials', 'failed_2fa', 'locked_out', 'suspended', 'failed_webauthn') NOT NULL,
    `failure_reason` VARCHAR(255) NULL,
    `is_suspicious` TINYINT(1) NOT NULL DEFAULT 0,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_login_history_user` (`user_id`),
    KEY `idx_login_history_status` (`status`),
    KEY `idx_login_history_created` (`created_at`),
    CONSTRAINT `fk_login_history_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 17. Audit Logs
CREATE TABLE IF NOT EXISTS `audit_logs` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `actor_user_id` BIGINT UNSIGNED NULL,
    `actor_role` VARCHAR(32) NOT NULL DEFAULT 'guest',
    `action` VARCHAR(100) NOT NULL,
    `target_type` VARCHAR(64) NULL,
    `target_id` VARCHAR(64) NULL,
    `description` TEXT NOT NULL,
    `metadata_json` JSON NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `user_agent` VARCHAR(255) NULL,
    `severity` ENUM('info', 'warning', 'critical') NOT NULL DEFAULT 'info',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_audit_actor` (`actor_user_id`),
    KEY `idx_audit_severity` (`severity`),
    KEY `idx_audit_action` (`action`),
    KEY `idx_audit_created` (`created_at`),
    CONSTRAINT `fk_audit_actor`
        FOREIGN KEY (`actor_user_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 18. Rate Limits (DB-backed throttling)
CREATE TABLE IF NOT EXISTS `rate_limits` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `rate_key` VARCHAR(191) NOT NULL,
    `hits` INT UNSIGNED NOT NULL DEFAULT 1,
    `window_start` DATETIME NOT NULL,
    `blocked_until` DATETIME NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_rate_limits_key` (`rate_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 19. Role Permissions (RBAC Matrix manageable by Administrator)
CREATE TABLE IF NOT EXISTS `role_permissions` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `role` ENUM('admin', 'lecturer', 'student') NOT NULL,
    `permission_key` VARCHAR(80) NOT NULL,
    `permission_label` VARCHAR(150) NOT NULL,
    `is_enabled` TINYINT(1) NOT NULL DEFAULT 1,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_role_perm` (`role`, `permission_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 20. Serverless PHP Sessions (for Vercel / stateless cloud deployments)
CREATE TABLE IF NOT EXISTS `php_sessions` (
    `id` VARCHAR(128) NOT NULL,
    `data` MEDIUMBLOB NOT NULL,
    `last_activity` INT UNSIGNED NOT NULL,
    PRIMARY KEY (`id`),
    KEY `idx_php_sessions_activity` (`last_activity`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 21. Database Binary Storage Fallback (for read-only serverless filesystems)
CREATE TABLE IF NOT EXISTS `stored_files` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `file_key` VARCHAR(64) NOT NULL,
    `category` ENUM('avatar', 'material') NOT NULL,
    `original_name` VARCHAR(255) NOT NULL,
    `mime_type` VARCHAR(120) NOT NULL,
    `file_size` INT UNSIGNED NOT NULL,
    `content` LONGBLOB NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_stored_files_key` (`file_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS = 1;
