<?php
declare(strict_types=1);

namespace SCMS\Services;

use PHPMailer\PHPMailer\Exception as MailerException;
use PHPMailer\PHPMailer\PHPMailer;

final class Mailer
{
    /**
     * Sends an HTML email via:
     *  1. HTTPS Email API (Brevo / Resend / SendGrid over port 443 — works on Railway/cloud hosts that block SMTP ports)
     *  2. Configured SMTP via PHPMailer (Gmail, Mailpit, institutional SMTP)
     *  3. Optional development log fallback (only in non-production unless MAIL_LOG_FALLBACK=true)
     *
     * @return array{sent: bool, transport: string, error?: string}
     */
    public static function send(string $toEmail, string $toName, string $subject, string $htmlBody, string $plainText = ''): array
    {
        $fromEmail = env('SMTP_FROM_EMAIL', 'noreply@scms.edu');
        $fromName = env('SMTP_FROM_NAME', 'SCMS Campus Security');
        $textBody = $plainText !== '' ? $plainText : strip_tags($htmlBody);

        $errors = [];

        // 1A. Brevo HTTPS Email API (port 443)
        $brevoKey = env('BREVO_API_KEY', '');
        if ($brevoKey !== '') {
            $res = self::postJson(
                'https://api.brevo.com/v3/smtp/email',
                ['api-key: ' . $brevoKey],
                [
                    'sender' => ['name' => $fromName, 'email' => $fromEmail],
                    'to' => [['email' => $toEmail, 'name' => $toName]],
                    'subject' => $subject,
                    'htmlContent' => $htmlBody,
                    'textContent' => $textBody,
                ]
            );
            if ($res['ok']) {
                return ['sent' => true, 'transport' => 'brevo_api'];
            }
            $errors[] = 'Brevo API: ' . $res['error'];
        }

        // 1B. Resend HTTPS Email API (port 443)
        $resendKey = env('RESEND_API_KEY', '');
        if ($resendKey !== '') {
            $resendFrom = env('RESEND_FROM_EMAIL', $fromEmail);
            $res = self::postJson(
                'https://api.resend.com/emails',
                ['Authorization: Bearer ' . $resendKey],
                [
                    'from' => "{$fromName} <{$resendFrom}>",
                    'to' => [$toEmail],
                    'subject' => $subject,
                    'html' => $htmlBody,
                    'text' => $textBody,
                ]
            );
            if ($res['ok']) {
                return ['sent' => true, 'transport' => 'resend_api'];
            }
            $errors[] = 'Resend API: ' . $res['error'];
        }

        // 1C. SendGrid HTTPS Email API (port 443)
        $sendgridKey = env('SENDGRID_API_KEY', '');
        if ($sendgridKey !== '') {
            $res = self::postJson(
                'https://api.sendgrid.com/v3/mail/send',
                ['Authorization: Bearer ' . $sendgridKey],
                [
                    'personalizations' => [[
                        'to' => [['email' => $toEmail, 'name' => $toName]],
                    ]],
                    'from' => ['email' => $fromEmail, 'name' => $fromName],
                    'subject' => $subject,
                    'content' => [
                        ['type' => 'text/plain', 'value' => $textBody],
                        ['type' => 'text/html', 'value' => $htmlBody],
                    ],
                ]
            );
            if ($res['ok']) {
                return ['sent' => true, 'transport' => 'sendgrid_api'];
            }
            $errors[] = 'SendGrid API: ' . $res['error'];
        }

        // 2. PHPMailer SMTP
        $host = env('SMTP_HOST', '');
        $port = envInt('SMTP_PORT', 587);
        $secure = strtolower(env('SMTP_SECURE', 'tls'));
        $user = env('SMTP_USER', '');
        $pass = env('SMTP_PASS', '');

        if ($host !== '') {
            try {
                $mail = new PHPMailer(true);
                $mail->isSMTP();
                $mail->Host = $host;
                $mail->Port = $port;
                $mail->Timeout = 10;
                $mail->CharSet = 'UTF-8';

                if ($user !== '' && $pass !== '') {
                    $mail->SMTPAuth = true;
                    $mail->Username = $user;
                    $mail->Password = $pass;
                } else {
                    $mail->SMTPAuth = false;
                }

                if ($secure === 'ssl' || $secure === 'smtps') {
                    $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
                } elseif ($secure === 'tls' || $secure === 'starttls') {
                    $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
                } else {
                    $mail->SMTPSecure = '';
                    $mail->SMTPAutoTLS = false;
                }

                $mail->setFrom($fromEmail, $fromName);
                $mail->addAddress($toEmail, $toName);
                $mail->isHTML(true);
                $mail->Subject = $subject;
                $mail->Body = $htmlBody;
                $mail->AltBody = $textBody;

                if ($mail->send()) {
                    return ['sent' => true, 'transport' => 'smtp'];
                }
            } catch (MailerException|\Throwable $e) {
                $errors[] = 'SMTP: ' . $e->getMessage();
                error_log('SCMS SMTP send error: ' . $e->getMessage());
            }
        }

        // 3. Development log fallback
        $isProd = strtolower(env('APP_ENV', 'production')) === 'production';
        $allowFallback = envBool('MAIL_LOG_FALLBACK', !$isProd);
        if ($allowFallback) {
            $logDir = SCMS_ROOT . '/storage/logs';
            if (!is_dir($logDir)) {
                mkdir($logDir, 0755, true);
            }
            $entry = sprintf(
                "[%s] TO: %s <%s> | SUBJECT: %s\n%s\n%s\n\n",
                gmdate('Y-m-d H:i:s \U\T\C'),
                $toName,
                $toEmail,
                $subject,
                $textBody,
                str_repeat('-', 70)
            );
            file_put_contents($logDir . '/mail_outbox.log', $entry, FILE_APPEND | LOCK_EX);
            return [
                'sent' => true,
                'transport' => 'dev_log_fallback',
                'error' => implode(' | ', $errors) ?: 'Recorded in local mail_outbox.log',
            ];
        }

        return [
            'sent' => false,
            'transport' => 'none',
            'error' => implode(' | ', $errors) ?: 'No email transport configured.',
        ];
    }

    /**
     * @return array{ok: bool, error: string}
     */
    private static function postJson(string $url, array $headers, array $payload): array
    {
        $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $allHeaders = array_merge(['Content-Type: application/json', 'Accept: application/json'], $headers);

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $json,
                CURLOPT_HTTPHEADER => $allHeaders,
                CURLOPT_TIMEOUT => 12,
            ]);
            $resp = curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $curlErr = curl_error($ch);
            curl_close($ch);

            if ($resp !== false && $code >= 200 && $code < 300) {
                return ['ok' => true, 'error' => ''];
            }
            $errMsg = $curlErr !== '' ? $curlErr : "HTTP {$code}: " . substr((string) $resp, 0, 200);
            error_log('SCMS Email API error: ' . $errMsg);
            return ['ok' => false, 'error' => $errMsg];
        }

        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", $allHeaders) . "\r\n",
                'content' => (string) $json,
                'timeout' => 12,
                'ignore_errors' => true,
            ],
        ]);
        $resp = @file_get_contents($url, false, $ctx);
        $statusLine = $http_response_header[0] ?? '';
        if (preg_match('/\s(2\d\d)\s/', $statusLine)) {
            return ['ok' => true, 'error' => ''];
        }
        $errMsg = ($statusLine ?: 'HTTP request failed') . ' ' . substr((string) $resp, 0, 200);
        error_log('SCMS Email API error: ' . $errMsg);
        return ['ok' => false, 'error' => $errMsg];
    }

    public static function sendTwoFactorCode(string $toEmail, string $toName, string $code, int $expiryMinutes = 10): array
    {
        $uni = e(env('UNIVERSITY_NAME', 'Meridian University of Technology'));
        $safeName = e($toName);
        $safeCode = e($code);
        $html = <<<HTML
        <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;">
          <div style="background:linear-gradient(135deg,#0f294a,#1e40af);padding:24px 28px;color:#ffffff;">
            <h2 style="margin:0;font-size:20px;">Smart Campus Management System</h2>
            <p style="margin:4px 0 0;font-size:13px;opacity:0.85;">{$uni} &bull; Security Verification</p>
          </div>
          <div style="padding:28px;">
            <p style="color:#0f172a;font-size:15px;margin-top:0;">Hello <strong>{$safeName}</strong>,</p>
            <p style="color:#475569;font-size:14px;line-height:1.6;">Use the one-time verification code below to complete your sign-in:</p>
            <div style="text-align:center;margin:24px 0;padding:18px;background:#f0f9ff;border:2px dashed #1d4ed8;border-radius:10px;">
              <span style="font-size:32px;font-weight:700;letter-spacing:8px;color:#1e3a8a;">{$safeCode}</span>
            </div>
            <p style="color:#64748b;font-size:13px;line-height:1.5;">This code expires in <strong>{$expiryMinutes} minutes</strong> and allows up to 5 attempts. If you did not request this login, please change your password immediately.</p>
          </div>
          <div style="background:#f8fafc;padding:14px 28px;border-top:1px solid #e2e8f0;color:#94a3b8;font-size:12px;">
            Automated security message from SCMS. Do not share this code with anyone.
          </div>
        </div>
        HTML;

        $plain = "Hello {$toName},\n\nYour SCMS 2FA verification code is: {$code}\nThis code expires in {$expiryMinutes} minutes.\n";
        return self::send($toEmail, $toName, "SCMS Verification Code: {$code}", $html, $plain);
    }

    public static function sendPasswordResetCode(string $toEmail, string $toName, string $code, string $resetLink): array
    {
        $uni = e(env('UNIVERSITY_NAME', 'Meridian University of Technology'));
        $safeName = e($toName);
        $safeCode = e($code);
        $safeLink = e($resetLink);
        $html = <<<HTML
        <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;">
          <div style="background:linear-gradient(135deg,#0f294a,#b45309);padding:24px 28px;color:#ffffff;">
            <h2 style="margin:0;font-size:20px;">Password Reset Request</h2>
            <p style="margin:4px 0 0;font-size:13px;opacity:0.85;">{$uni} &bull; SCMS Account Recovery</p>
          </div>
          <div style="padding:28px;">
            <p style="color:#0f172a;font-size:15px;margin-top:0;">Hello <strong>{$safeName}</strong>,</p>
            <p style="color:#475569;font-size:14px;line-height:1.6;">We received a request to reset your SCMS password. Enter the verification code below on the reset page:</p>
            <div style="text-align:center;margin:22px 0;padding:18px;background:#fffbeb;border:2px dashed #d97706;border-radius:10px;">
              <span style="font-size:30px;font-weight:700;letter-spacing:8px;color:#92400e;">{$safeCode}</span>
            </div>
            <p style="text-align:center;margin:18px 0;">
              <a href="{$safeLink}" style="display:inline-block;padding:10px 22px;background:#1e3a8a;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:600;">Open Password Reset Page</a>
            </p>
            <p style="color:#64748b;font-size:13px;">This code expires in <strong>15 minutes</strong>. If you did not request a password reset, ignore this email.</p>
          </div>
        </div>
        HTML;

        $plain = "Hello {$toName},\n\nYour SCMS password reset code is: {$code}\nReset link: {$resetLink}\nExpires in 15 minutes.\n";
        return self::send($toEmail, $toName, "SCMS Password Reset Code: {$code}", $html, $plain);
    }
}
