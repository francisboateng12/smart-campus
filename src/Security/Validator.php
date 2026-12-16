<?php
declare(strict_types=1);

namespace SCMS\Security;

final class Validator
{
    public static function cleanString(?string $value, int $maxLength = 255): string
    {
        $val = trim((string) $value);
        $val = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $val) ?? '';
        if (mb_strlen($val, 'UTF-8') > $maxLength) {
            $val = mb_substr($val, 0, $maxLength, 'UTF-8');
        }
        return $val;
    }

    public static function isValidEmail(string $email): bool
    {
        return filter_var($email, FILTER_VALIDATE_EMAIL) !== false && strlen($email) <= 191;
    }

    public static function isValidPhone(string $phone): bool
    {
        return (bool) preg_match('/^\+?[0-9\s\-()]{7,25}$/', $phone);
    }

    public static function isValidIdentifierCode(string $code): bool
    {
        return (bool) preg_match('/^[A-Za-z0-9\-\/_]{3,40}$/', $code);
    }

    /**
     * Enforces strong university account password policy.
     * @return string[] List of error messages (empty if valid)
     */
    public static function passwordErrors(string $password): array
    {
        $errors = [];
        if (strlen($password) < 8) {
            $errors[] = 'Password must be at least 8 characters long.';
        }
        if (strlen($password) > 128) {
            $errors[] = 'Password must not exceed 128 characters.';
        }
        if (!preg_match('/[A-Z]/', $password)) {
            $errors[] = 'Password must contain at least one uppercase letter.';
        }
        if (!preg_match('/[a-z]/', $password)) {
            $errors[] = 'Password must contain at least one lowercase letter.';
        }
        if (!preg_match('/[0-9]/', $password)) {
            $errors[] = 'Password must contain at least one digit.';
        }
        if (!preg_match('/[^A-Za-z0-9]/', $password)) {
            $errors[] = 'Password must contain at least one special character.';
        }
        return $errors;
    }

    /**
     * Validates an uploaded image or document safely using finfo + extension whitelist.
     * @return array{ok: bool, error?: string, ext?: string, mime?: string, size?: int}
     */
    public static function validateUpload(array $file, array $allowedMimes, int $maxBytes): array
    {
        if (!isset($file['error']) || is_array($file['error'])) {
            return ['ok' => false, 'error' => 'Invalid file upload payload.'];
        }

        if ($file['error'] !== UPLOAD_ERR_OK) {
            return ['ok' => false, 'error' => 'File upload failed with error code ' . (int) $file['error'] . '.'];
        }

        $size = (int) ($file['size'] ?? 0);
        if ($size <= 0 || $size > $maxBytes) {
            $mb = round($maxBytes / (1024 * 1024), 1);
            return ['ok' => false, 'error' => "File size must be between 1 byte and {$mb} MB."];
        }

        $tmpPath = (string) ($file['tmp_name'] ?? '');
        if ($tmpPath === '' || !is_uploaded_file($tmpPath)) {
            return ['ok' => false, 'error' => 'Uploaded file failed integrity verification.'];
        }

        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $mime = (string) $finfo->file($tmpPath);
        if (!isset($allowedMimes[$mime])) {
            return ['ok' => false, 'error' => 'Unsupported or unsafe file type (' . $mime . ').'];
        }

        $origName = (string) ($file['name'] ?? '');
        $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
        $expectedExts = (array) $allowedMimes[$mime];
        if (!in_array($ext, $expectedExts, true)) {
            return ['ok' => false, 'error' => 'File extension does not match its detected content type.'];
        }

        return [
            'ok' => true,
            'ext' => $ext,
            'mime' => $mime,
            'size' => $size,
        ];
    }
}
