<?php
declare(strict_types=1);

namespace SCMS\Security;

use RuntimeException;

/**
 * Pure-PHP WebAuthn (FIDO2 / Passkeys) Cryptographic Verification Helper.
 * Supports Fingerprint, Face ID, Windows Hello, and hardware security keys.
 * Only public-key credentials are stored; raw biometric data never leaves the user's device.
 */
final class WebAuthnHelper
{
    public static function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $encoded): string
    {
        $pad = strlen($encoded) % 4;
        if ($pad > 0) {
            $encoded .= str_repeat('=', 4 - $pad);
        }
        $decoded = base64_decode(strtr($encoded, '-_', '+/'), true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid base64url payload.');
        }
        return $decoded;
    }

    public static function rpId(): string
    {
        $host = $_SERVER['HTTP_HOST'] ?? parse_url(env('APP_URL', 'http://localhost'), PHP_URL_HOST) ?? 'localhost';
        $colon = strpos($host, ':');
        if ($colon !== false) {
            $host = substr($host, 0, $colon);
        }
        return strtolower($host);
    }

    public static function createRegistrationOptions(array $user, array $existingCredentials): array
    {
        $challenge = random_bytes(32);
        $rpId = self::rpId();

        $exclude = [];
        foreach ($existingCredentials as $cred) {
            $exclude[] = [
                'type' => 'public-key',
                'id' => $cred['credential_id'],
            ];
        }

        return [
            'challenge' => self::base64UrlEncode($challenge),
            'challenge_raw_b64' => base64_encode($challenge),
            'publicKey' => [
                'rp' => [
                    'name' => env('APP_NAME', 'Smart Campus Management System'),
                    'id' => $rpId,
                ],
                'user' => [
                    'id' => self::base64UrlEncode((string) $user['id']),
                    'name' => $user['email'],
                    'displayName' => $user['full_name'],
                ],
                'challenge' => self::base64UrlEncode($challenge),
                'pubKeyCredParams' => [
                    ['type' => 'public-key', 'alg' => -7],   // ES256 (ECDSA P-256)
                    ['type' => 'public-key', 'alg' => -257], // RS256 (RSA PKCS#1 v1.5)
                ],
                'timeout' => 60000,
                'attestation' => 'none',
                'excludeCredentials' => $exclude,
                'authenticatorSelection' => [
                    'residentKey' => 'preferred',
                    'requireResidentKey' => false,
                    'userVerification' => 'preferred',
                ],
            ],
        ];
    }

    public static function createAuthenticationOptions(array $allowedCredentialIds = []): array
    {
        $challenge = random_bytes(32);
        $rpId = self::rpId();

        $allow = [];
        foreach ($allowedCredentialIds as $credId) {
            $allow[] = [
                'type' => 'public-key',
                'id' => $credId,
            ];
        }

        $publicKey = [
            'challenge' => self::base64UrlEncode($challenge),
            'timeout' => 60000,
            'rpId' => $rpId,
            'userVerification' => 'preferred',
        ];
        if (!empty($allow)) {
            $publicKey['allowCredentials'] = $allow;
        }

        return [
            'challenge_raw_b64' => base64_encode($challenge),
            'publicKey' => $publicKey,
        ];
    }

    /**
     * Verifies navigator.credentials.create() payload and extracts public key PEM + COSE.
     * @return array{credential_id: string, public_key_pem: string, public_key_cose: string, algorithm: int, sign_count: int, aaguid: string}
     */
    public static function verifyRegistrationResponse(
        array $payload,
        string $expectedChallengeRaw,
        string $expectedOrigin,
        string $rpId
    ): array {
        $clientDataRaw = self::base64UrlDecode((string) ($payload['clientDataJSON'] ?? ''));
        $attestationRaw = self::base64UrlDecode((string) ($payload['attestationObject'] ?? ''));

        $clientData = json_decode($clientDataRaw, true);
        if (!is_array($clientData)) {
            throw new RuntimeException('Invalid clientDataJSON.');
        }

        if (($clientData['type'] ?? '') !== 'webauthn.create') {
            throw new RuntimeException('Unexpected WebAuthn ceremony type.');
        }

        $expectedChallengeB64 = self::base64UrlEncode($expectedChallengeRaw);
        if (!hash_equals($expectedChallengeB64, (string) ($clientData['challenge'] ?? ''))) {
            throw new RuntimeException('WebAuthn registration challenge mismatch.');
        }

        self::assertOriginMatches((string) ($clientData['origin'] ?? ''), $expectedOrigin);

        $offset = 0;
        $attestation = self::decodeCbor($attestationRaw, $offset);
        if (!is_array($attestation) || empty($attestation['authData'])) {
            throw new RuntimeException('Invalid attestationObject CBOR structure.');
        }

        $authData = (string) $attestation['authData'];
        $parsed = self::parseAuthData($authData, true);

        if (!hash_equals(hash('sha256', $rpId, true), $parsed['rpIdHash'])) {
            throw new RuntimeException('WebAuthn RP ID hash mismatch.');
        }
        if (($parsed['flags'] & 0x01) === 0) {
            throw new RuntimeException('User Presence (UP) flag was not set by authenticator.');
        }
        if (empty($parsed['credentialId']) || empty($parsed['coseKey'])) {
            throw new RuntimeException('Attested credential data missing.');
        }

        [$pem, $alg] = self::coseKeyToPem($parsed['coseKey']);

        return [
            'credential_id' => self::base64UrlEncode($parsed['credentialId']),
            'public_key_pem' => $pem,
            'public_key_cose' => base64_encode($parsed['coseKeyRaw']),
            'algorithm' => $alg,
            'sign_count' => $parsed['signCount'],
            'aaguid' => $parsed['aaguid'],
        ];
    }

    /**
     * Verifies navigator.credentials.get() signature against stored public key PEM.
     * @return array{new_sign_count: int, sign_count_warning: bool}
     */
    public static function verifyAuthenticationResponse(
        array $payload,
        array $storedCred,
        string $expectedChallengeRaw,
        string $expectedOrigin,
        string $rpId
    ): array {
        $clientDataRaw = self::base64UrlDecode((string) ($payload['clientDataJSON'] ?? ''));
        $authDataRaw = self::base64UrlDecode((string) ($payload['authenticatorData'] ?? ''));
        $signatureRaw = self::base64UrlDecode((string) ($payload['signature'] ?? ''));

        $clientData = json_decode($clientDataRaw, true);
        if (!is_array($clientData)) {
            throw new RuntimeException('Invalid clientDataJSON.');
        }

        if (($clientData['type'] ?? '') !== 'webauthn.get') {
            throw new RuntimeException('Unexpected WebAuthn assertion type.');
        }

        $expectedChallengeB64 = self::base64UrlEncode($expectedChallengeRaw);
        if (!hash_equals($expectedChallengeB64, (string) ($clientData['challenge'] ?? ''))) {
            throw new RuntimeException('WebAuthn authentication challenge mismatch.');
        }

        self::assertOriginMatches((string) ($clientData['origin'] ?? ''), $expectedOrigin);

        $parsed = self::parseAuthData($authDataRaw, false);
        if (!hash_equals(hash('sha256', $rpId, true), $parsed['rpIdHash'])) {
            throw new RuntimeException('WebAuthn RP ID hash mismatch.');
        }
        if (($parsed['flags'] & 0x01) === 0) {
            throw new RuntimeException('User Presence (UP) flag was not set.');
        }

        $signedData = $authDataRaw . hash('sha256', $clientDataRaw, true);
        $pubKey = openssl_pkey_get_public((string) $storedCred['public_key_pem']);
        if ($pubKey === false) {
            throw new RuntimeException('Stored public key could not be loaded.');
        }

        $verified = openssl_verify($signedData, $signatureRaw, $pubKey, OPENSSL_ALGO_SHA256);
        if ($verified !== 1) {
            throw new RuntimeException('Cryptographic passkey signature verification failed.');
        }

        $oldCount = (int) $storedCred['sign_count'];
        $newCount = $parsed['signCount'];
        $warning = false;
        if (($oldCount > 0 || $newCount > 0) && $newCount <= $oldCount) {
            $warning = true;
        }

        return [
            'new_sign_count' => $newCount,
            'sign_count_warning' => $warning,
        ];
    }

    private static function assertOriginMatches(string $actualOrigin, string $expectedOrigin): void
    {
        if (strtolower($actualOrigin) !== strtolower($expectedOrigin)) {
            throw new RuntimeException("WebAuthn origin mismatch: expected {$expectedOrigin}, got {$actualOrigin}");
        }
    }

    private static function parseAuthData(string $authData, bool $expectAttested): array
    {
        if (strlen($authData) < 37) {
            throw new RuntimeException('Authenticator data too short.');
        }
        $rpIdHash = substr($authData, 0, 32);
        $flags = ord($authData[32]);
        $signCount = unpack('N', substr($authData, 33, 4))[1];

        $result = [
            'rpIdHash' => $rpIdHash,
            'flags' => $flags,
            'signCount' => (int) $signCount,
            'aaguid' => '',
            'credentialId' => '',
            'coseKey' => null,
            'coseKeyRaw' => '',
        ];

        $hasAttested = ($flags & 0x40) !== 0;
        if ($expectAttested && $hasAttested) {
            if (strlen($authData) < 55) {
                throw new RuntimeException('Attested credential data truncated.');
            }
            $aaguidBin = substr($authData, 37, 16);
            $credLen = unpack('n', substr($authData, 53, 2))[1];
            if (strlen($authData) < 55 + $credLen) {
                throw new RuntimeException('Credential ID length out of bounds.');
            }
            $credId = substr($authData, 55, $credLen);
            $coseOffset = 55 + $credLen;
            $coseStart = $coseOffset;
            $coseKey = self::decodeCbor($authData, $coseOffset);

            $result['aaguid'] = bin2hex($aaguidBin);
            $result['credentialId'] = $credId;
            $result['coseKey'] = $coseKey;
            $result['coseKeyRaw'] = substr($authData, $coseStart, $coseOffset - $coseStart);
        }

        return $result;
    }

    /**
     * Converts a decoded COSE_Key map into an OpenSSL PEM public key.
     * Supports ES256 (EC2 P-256, alg -7) and RS256 (RSA, alg -257).
     * @return array{0: string, 1: int}
     */
    public static function coseKeyToPem(array $cose): array
    {
        $kty = (int) ($cose[1] ?? 0);
        $alg = (int) ($cose[3] ?? 0);

        if ($kty === 2) {
            // EC2 key (P-256)
            $crv = (int) ($cose[-1] ?? 0);
            $x = (string) ($cose[-2] ?? '');
            $y = (string) ($cose[-3] ?? '');
            if ($crv !== 1 || strlen($x) !== 32 || strlen($y) !== 32) {
                throw new RuntimeException('Unsupported EC2 curve or key coordinates.');
            }
            $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . $x . $y;
            $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
            return [$pem, $alg !== 0 ? $alg : -7];
        }

        if ($kty === 3) {
            // RSA key
            $n = (string) ($cose[-1] ?? '');
            $e = (string) ($cose[-2] ?? '');
            if ($n === '' || $e === '') {
                throw new RuntimeException('Invalid RSA COSE key.');
            }
            $rsaPub = self::asn1Sequence(self::asn1Integer($n) . self::asn1Integer($e));
            $algId = hex2bin('300d06092a864886f70d0101010500');
            $spki = self::asn1Sequence($algId . self::asn1BitString($rsaPub));
            $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
            return [$pem, $alg !== 0 ? $alg : -257];
        }

        throw new RuntimeException('Unsupported COSE key type: ' . $kty);
    }

    private static function asn1Length(int $len): string
    {
        if ($len < 128) {
            return chr($len);
        }
        $bytes = '';
        while ($len > 0) {
            $bytes = chr($len & 0xff) . $bytes;
            $len >>= 8;
        }
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function asn1Sequence(string $content): string
    {
        return "\x30" . self::asn1Length(strlen($content)) . $content;
    }

    private static function asn1Integer(string $unsignedBytes): string
    {
        $unsignedBytes = ltrim($unsignedBytes, "\x00");
        if ($unsignedBytes === '') {
            $unsignedBytes = "\x00";
        }
        if ((ord($unsignedBytes[0]) & 0x80) !== 0) {
            $unsignedBytes = "\x00" . $unsignedBytes;
        }
        return "\x02" . self::asn1Length(strlen($unsignedBytes)) . $unsignedBytes;
    }

    private static function asn1BitString(string $bytes): string
    {
        return "\x03" . self::asn1Length(strlen($bytes) + 1) . "\x00" . $bytes;
    }

    /**
     * Minimal RFC 8949 CBOR decoder for WebAuthn attestationObject & COSE keys.
     */
    public static function decodeCbor(string $data, int &$offset = 0): mixed
    {
        if (!isset($data[$offset])) {
            throw new RuntimeException('Unexpected end of CBOR data.');
        }

        $initial = ord($data[$offset++]);
        $major = $initial >> 5;
        $additional = $initial & 0x1f;

        $readLength = static function (int $add) use ($data, &$offset): int {
            if ($add < 24) {
                return $add;
            }
            if ($add === 24) {
                return ord($data[$offset++]);
            }
            if ($add === 25) {
                $val = unpack('n', substr($data, $offset, 2))[1];
                $offset += 2;
                return (int) $val;
            }
            if ($add === 26) {
                $val = unpack('N', substr($data, $offset, 4))[1];
                $offset += 4;
                return (int) $val;
            }
            if ($add === 27) {
                $val = unpack('J', substr($data, $offset, 8))[1];
                $offset += 8;
                return (int) $val;
            }
            throw new RuntimeException('Unsupported CBOR length encoding: ' . $add);
        };

        switch ($major) {
            case 0: // Unsigned integer
                return $readLength($additional);
            case 1: // Negative integer
                return -1 - $readLength($additional);
            case 2: // Byte string
                $len = $readLength($additional);
                $bytes = substr($data, $offset, $len);
                $offset += $len;
                return $bytes;
            case 3: // Text string
                $len = $readLength($additional);
                $text = substr($data, $offset, $len);
                $offset += $len;
                return $text;
            case 4: // Array
                $count = $readLength($additional);
                $arr = [];
                for ($i = 0; $i < $count; $i++) {
                    $arr[] = self::decodeCbor($data, $offset);
                }
                return $arr;
            case 5: // Map
                $count = $readLength($additional);
                $map = [];
                for ($i = 0; $i < $count; $i++) {
                    $k = self::decodeCbor($data, $offset);
                    $v = self::decodeCbor($data, $offset);
                    $map[$k] = $v;
                }
                return $map;
            case 6: // Tag
                $readLength($additional);
                return self::decodeCbor($data, $offset);
            case 7: // Simple/float
                if ($additional === 20) return false;
                if ($additional === 21) return true;
                if ($additional === 22 || $additional === 23) return null;
                throw new RuntimeException('Unsupported CBOR simple value: ' . $additional);
            default:
                throw new RuntimeException('Unknown CBOR major type.');
        }
    }
}
