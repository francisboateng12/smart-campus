<?php
declare(strict_types=1);

namespace SCMS\Security;

use RuntimeException;

/**
 * Cryptographic Password Security:
 * 1. Generates a unique 32-byte (64-hex) CSPRNG per-user salt.
 * 2. Combines salt + password with secret environment PEPPER via HMAC-SHA256.
 * 3. Hashes the keyed digest using Argon2id (with strong memory & time costs).
 * Never stores plaintext passwords or exposes the secret pepper.
 */
final class PasswordHasher
{
    public const ALGORITHM = 'argon2id';
    private const ARGON_OPTIONS = [
        'memory_cost' => 65536, // 64 MiB
        'time_cost' => 4,
        'threads' => 1,
    ];

    private static function getPepper(): string
    {
        $pepper = env('PASSWORD_PEPPER', '');
        if (strlen($pepper) < 32) {
            throw new RuntimeException('Security configuration error: PASSWORD_PEPPER is missing or too weak.');
        }
        return $pepper;
    }

    public static function pepperVersion(): string
    {
        return env('PEPPER_VERSION', 'v1');
    }

    public static function generateSalt(): string
    {
        return bin2hex(random_bytes(32));
    }

    /**
     * @return array{algorithm: string, salt: string, password_hash: string, pepper_version: string, hash_params: string}
     */
    public static function createCredential(string $plainPassword): array
    {
        $salt = self::generateSalt();
        $pepper = self::getPepper();
        $keyedInput = hash_hmac('sha256', $salt . '|' . $plainPassword, $pepper);

        $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
        $algoName = defined('PASSWORD_ARGON2ID') ? 'argon2id' : 'bcrypt';
        $options = defined('PASSWORD_ARGON2ID') ? self::ARGON_OPTIONS : ['cost' => 12];

        $hash = password_hash($keyedInput, $algo, $options);
        if (!is_string($hash) || $hash === '') {
            throw new RuntimeException('Failed to hash password securely.');
        }

        $params = defined('PASSWORD_ARGON2ID')
            ? sprintf('memory=%d,time=%d,threads=%d', self::ARGON_OPTIONS['memory_cost'], self::ARGON_OPTIONS['time_cost'], self::ARGON_OPTIONS['threads'])
            : 'cost=12';

        return [
            'algorithm' => $algoName,
            'salt' => $salt,
            'password_hash' => $hash,
            'pepper_version' => self::pepperVersion(),
            'hash_params' => $params,
        ];
    }

    public static function verify(string $plainPassword, string $salt, string $storedHash): bool
    {
        if ($plainPassword === '' || $salt === '' || $storedHash === '') {
            return false;
        }
        $pepper = self::getPepper();
        $keyedInput = hash_hmac('sha256', $salt . '|' . $plainPassword, $pepper);
        return password_verify($keyedInput, $storedHash);
    }
}
