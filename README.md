# Smart Campus Management System (SCMS)

A full-stack, security-hardened university management system built with **PHP 8+**, **MySQL**, **HTML5/CSS3**, **JavaScript**, **Bootstrap 5**, and **Chart.js** for Computer Science & Information Technology final-year academic deployment.

---

## Key Features & Security Architecture

- **Three Role-Based Portals (RBAC)**:
  - **Administrator** (`francisboateng2004@icloud.com`): Campus analytics, Department & Course CRUD, Student/Lecturer management, RBAC permissions matrix, announcements, and a protected **Cybersecurity & Password Auditing Center**.
  - **Lecturer**: Assigned course rosters, course material uploads (validated MIME & extension), batch attendance registers, automated examination grade/GP publishing, and class announcements.
  - **Student**: Course registration, examination results & cumulative GPA transcript, session attendance tracking, authorized material downloads, and announcements/notifications.
- **Advanced Password Security (Salt + Pepper + Argon2id)**:
  - Unique 32-byte CSPRNG salt (`random_bytes(32)`) per user stored in `password_credentials.salt`.
  - Secret server-side `PASSWORD_PEPPER` stored solely in `.env` outside the database.
  - Keyed `HMAC-SHA256(salt | password, pepper)` hashed with **Argon2id** (`memory_cost=65536, time_cost=4, threads=1`).
  - Admin Security Dashboard audits algorithms, salts, hashes, and timestamps without ever exposing plaintext passwords or the pepper.
- **Mandatory Email Two-Factor Authentication (2FA)**:
  - Applies to Students, Lecturers, and the Administrator via **PHPMailer** SMTP.
  - Enforces 10-minute expiry, 5 max attempts, and 60-second resend cooldown.
- **Fingerprint, Face ID & Windows Hello (FIDO2 WebAuthn)**:
  - Pure-PHP CBOR/COSE/OpenSSL WebAuthn registration and assertion verification.
  - Stores only asymmetric public-key credentials in `webauthn_credentials` (no biometric images or templates ever leave the user's device).
- **Defense-in-Depth**:
  - Strict PDO prepared statements (`ATTR_EMULATE_PREPARES => false`), CSRF tokens, `HttpOnly`/`SameSite=Lax` sessions with idle timeout, DB-backed rate limiting, account lockout after 5 failed attempts, suspicious login detection, and immutable `audit_logs`.

---

## Folder Structure

```text
smart-campus/
├── .env.example          # Environment configuration template
├── .htaccess             # Security headers & sensitive directory protection
├── composer.json         # Project metadata & PHPMailer dependency
├── database/
│   ├── schema.sql        # 19-table MySQL relational schema
│   └── seed.php          # Seeds departments, RBAC matrix, courses, and env Admin
├── config/               # env.php, database.php, app.php
├── src/
│   ├── Security/         # Auth, Csrf, PasswordHasher, RateLimiter, Session, Validator, AuditLogger, WebAuthnHelper
│   └── Services/         # Mailer, TwoFactorService, NotificationService, AcademicHelper
├── includes/             # header.php, navbar.php, sidebar.php, footer.php
├── assets/               # style.css, app.js, webauthn.js, protected uploads/
├── admin/                # Admin Dashboard, Departments, Courses, Users, Academics, Announcements, Security Audit
├── lecturer/             # Lecturer Dashboard, Courses, Materials, Attendance, Results, Announcements
├── student/              # Student Dashboard, Courses, Results, Attendance, Materials, Announcements
├── api/                  # webauthn.php, notifications.php
├── tests/                # run_tests.php (unit + crypto + HTTP E2E suite)
├── index.php             # University Homepage
├── register.php          # Student & Lecturer Registration
├── login.php             # Password + Email 2FA & WebAuthn Passkey Sign-In
├── verify-2fa.php        # 6-digit Email OTP verification
├── forgot-password.php   # Password recovery request
├── reset-password.php    # Password reset verification
├── profile.php           # Profile, Avatar Upload, Password Change, Passkey Enrollment
└── install.php           # Environment & XAMPP readiness checker
```

---

## Installation & Running on XAMPP

### 1. Place Project in XAMPP `htdocs`
Copy or move the `smart-campus` folder into your XAMPP document root:
```text
C:\xampp\htdocs\smart-campus
```
*(If using Laragon alongside XAMPP, you can also run directly from `C:\laragon\www\...` or map an Apache VirtualHost.)*

### 2. Start Apache & MySQL in XAMPP
Open **XAMPP Control Panel** and click **Start** on **Apache** and **MySQL**.

### 3. Import the Database Schema
Option A — **phpMyAdmin**:
1. Open `http://localhost/phpmyadmin`.
2. Click **Import**, select `database/schema.sql`, and click **Go** (this creates `scms_db` and all 19 tables).

Option B — **Command Prompt / PowerShell**:
```powershell
C:\xampp\mysql\bin\mysql.exe -u root < C:\xampp\htdocs\smart-campus\database\schema.sql
```

### 4. Configure `.env`
Copy `.env.example` to `.env`:
```powershell
copy C:\xampp\htdocs\smart-campus\.env.example C:\xampp\htdocs\smart-campus\.env
```
Edit `.env` and set:
1. **Database** (`DB_HOST=127.0.0.1`, `DB_PORT=3306` for XAMPP, `DB_NAME=scms_db`, `DB_USER=root`, `DB_PASS=`).
2. **Cryptographic Secrets** (generate two 64-char hex random keys):
   ```powershell
   C:\xampp\php\php.exe -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"
   ```
   Paste them into `PASSWORD_PEPPER` and `APP_KEY`.
3. **Initial Administrator Password**:
   Set `ADMIN_EMAIL=francisboateng2004@icloud.com` and `ADMIN_INITIAL_PASSWORD=<your-strong-password>`.
4. **SMTP Email Service (for 2FA & Password Resets)**:
   - For Gmail SMTP: `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_SECURE=tls`, `SMTP_USER=your@gmail.com`, `SMTP_PASS=your_app_password`.
   - For local testing without internet/SMTP: leave `MAIL_LOG_FALLBACK=true` and inspect outgoing emails in `storage/logs/mail_outbox.log`.

### 5. Seed Initial Data & Administrator Account
Run the CLI seeder once:
```powershell
C:\xampp\php\php.exe C:\xampp\htdocs\smart-campus\database\seed.php
```

### 6. Verify & Launch
1. Check readiness: `http://localhost/smart-campus/install.php`
2. Open the application: `http://localhost/smart-campus/`
3. Sign in as Administrator (`francisboateng2004@icloud.com`) with your `.env` `ADMIN_INITIAL_PASSWORD` and complete Email 2FA.
4. Enroll a **Fingerprint / Face ID / Windows Hello** passkey from **Profile & Passkeys** (`http://localhost/smart-campus/profile.php`). Note: WebAuthn works on `http://localhost` and `https://` origins.

---

## Running Automated Tests

```powershell
C:\xampp\php\php.exe C:\xampp\htdocs\smart-campus\tests\run_tests.php
```

---

## Deploying Online Directly from GitHub (Docker / Railway / Render)

This repository includes a production `Dockerfile`, `docker/entrypoint.sh`, and idempotent `database/init.php`:
1. **Railway (Recommended — includes PHP Docker + MySQL + HTTPS)**:
   - Create a project on Railway -> **Deploy from GitHub repo** -> select `francisboateng12/smart-campus`.
   - Click **+ New -> Database -> Add MySQL** (the container automatically reads Railway's `MYSQLHOST`, `MYSQLPORT`, `MYSQLDATABASE`, `MYSQLUSER`, `MYSQLPASSWORD` variables and auto-imports `schema.sql` + `seed.php`).
   - Set environment variables in Railway:
     - `APP_ENV=production`
     - `APP_URL=https://<your-railway-domain>.up.railway.app`
     - `PASSWORD_PEPPER=<64-char-hex>`
     - `APP_KEY=<64-char-hex>`
     - `ADMIN_EMAIL=francisboateng2004@icloud.com`
     - `ADMIN_INITIAL_PASSWORD=<strong-password>`
     - `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM_EMAIL`
2. **Render + Free Cloud MySQL (e.g., Aiven / TiDB Cloud)**:
   - Create a free MySQL database on Aiven or TiDB Cloud, then create a **Web Service** on Render connected to `francisboateng12/smart-campus` (Docker runtime) and set `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASS` plus the security and SMTP variables above.
