<?php

declare(strict_types=1);

namespace PbootAuth;

/**
 * **HS256 JWT** 签发与校验 ✓（A04/A05/A06 ✓）+ **PBKDF2** 口令哈希 ✓（A16 ✓）。
 *
 * 核心实现**零第三方依赖** ✓ —— 只用 PHP 内置 ✓。
 */
final class Jwt
{
    /**
     * 签发 **HS256** JWT ✓（A05 ✓）。
     *
     * @param array<string, mixed> $claims 载荷 ✓
     */
    public static function sign(
        string $secret,
        array $claims,
        int $nowUnix,
        int $expiresIn
    ): string {
        if (!Rules::validateSecret($secret)) {
            throw new \InvalidArgumentException('auth: secret too short');
        }
        if (!array_key_exists(Constants::CLAIM_IAT, $claims)) {
            $claims[Constants::CLAIM_IAT] = $nowUnix;
        }
        if (!array_key_exists(Constants::CLAIM_EXP, $claims)) {
            $claims[Constants::CLAIM_EXP] = $nowUnix + $expiresIn;
        }
        $header = b64UrlEncode(json_encode(['alg' => 'HS256', 'typ' => 'JWT'], JSON_UNESCAPED_SLASHES));
        $payload = b64UrlEncode(json_encode($claims, JSON_UNESCAPED_SLASHES));
        $signingInput = $header . '.' . $payload;
        $signature = b64UrlEncode(hmacSha256($secret, $signingInput));
        return $signingInput . '.' . $signature;
    }

    /**
     * 校验 **HS256** JWT ✓（A06 ✓）。
     *
     * @return array{0: string, 1: array<string, mixed>|null} 统一码 + 载荷 ✓ —— 失败时载荷为 **null** ✓
     */
    public static function verify(
        string $secret,
        string $token,
        int $nowUnix,
        int $clockSkew,
        string $issuer,
        string $audience,
        bool $requireExpiration
    ): array {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return [AuthCode::INVALID_TOKEN, null];
        }
        $headerJson = b64UrlDecode($parts[0]);
        $payloadJson = b64UrlDecode($parts[1]);
        if ($headerJson === null || $payloadJson === null) {
            return [AuthCode::INVALID_TOKEN, null];
        }
        $header = json_decode($headerJson, true);
        if (!is_array($header) || ($header['alg'] ?? '') !== 'HS256' || ($header['typ'] ?? '') !== 'JWT') {
            return [AuthCode::INVALID_TOKEN, null];
        }
        $claims = json_decode($payloadJson, true);
        // 载荷必须是 **JSON 对象** ✓ —— 数组 / 标量非法 ✓（A04 ✓）
        if (!is_array($claims) || array_is_list($claims)) {
            return [AuthCode::INVALID_TOKEN, null];
        }
        $signature = b64UrlDecode($parts[2]);
        if ($signature === null) {
            return [AuthCode::INVALID_TOKEN, null];
        }
        $expected = hmacSha256($secret, $parts[0] . '.' . $parts[1]);
        // **常量时间比较** ✓（A04 ✓）
        if (!hash_equals($expected, $signature)) {
            return [AuthCode::INVALID_SIGNATURE, null];
        }
        if ($requireExpiration) {
            if (!array_key_exists(Constants::CLAIM_EXP, $claims)) {
                return [AuthCode::INVALID_TOKEN, null];
            }
            $exp = self::toInt($claims[Constants::CLAIM_EXP]);
            if ($exp === null) {
                return [AuthCode::INVALID_TOKEN, null];
            }
            if ($nowUnix >= $exp + $clockSkew) {
                return [AuthCode::EXPIRED, null];
            }
        }
        if (array_key_exists(Constants::CLAIM_NBF, $claims)) {
            $nbf = self::toInt($claims[Constants::CLAIM_NBF]);
            if ($nbf === null) {
                return [AuthCode::INVALID_TOKEN, null];
            }
            if ($nowUnix + $clockSkew < $nbf) {
                return [AuthCode::NOT_YET_VALID, null];
            }
        }
        if ($issuer !== '' && ($claims[Constants::CLAIM_ISS] ?? null) !== $issuer) {
            return [AuthCode::INVALID_ISSUER, null];
        }
        if ($audience !== '' && ($claims[Constants::CLAIM_AUD] ?? null) !== $audience) {
            return [AuthCode::INVALID_AUDIENCE, null];
        }
        return [AuthCode::OK, $claims];
    }

    /**
     * 造**口令哈希** ✓（A16 ✓）。
     *
     * 格式 ✓：`pbkdf2-sha256$<iter>$<salt_b64>$<hash_b64>` ✓
     */
    public static function hashPassword(string $password, int $iterations): string
    {
        $count = $iterations <= 0 ? Constants::DEFAULT_PASSWORD_ITERATIONS : $iterations;
        if ($count < Constants::MIN_PASSWORD_ITERATIONS) {
            throw new \InvalidArgumentException('auth: password iterations too low');
        }
        $salt = random_bytes(Constants::PASSWORD_SALT_LENGTH);
        $derived = pbkdf2Sha256($password, $salt, $count, Constants::PASSWORD_HASH_LENGTH);
        return Constants::PASSWORD_HASH_PREFIX . $count . '$'
            . base64_encode($salt) . '$' . base64_encode($derived);
    }

    /**
     * 校验**口令哈希** ✓（A16 ✓）—— 比较用**常量时间** ✓。
     */
    public static function verifyPassword(string $hash, string $password): bool
    {
        $parts = explode('$', $hash);
        if (count($parts) !== 4 || $parts[0] !== 'pbkdf2-sha256') {
            return false;
        }
        $iterations = (int) $parts[1];
        if ($iterations < Constants::MIN_PASSWORD_ITERATIONS) {
            return false;
        }
        $salt = base64_decode($parts[2], true);
        $expected = base64_decode($parts[3], true);
        if ($salt === false || $expected === false) {
            return false;
        }
        $derived = pbkdf2Sha256($password, $salt, $iterations, strlen($expected));
        return hash_equals($expected, $derived);
    }

    /**
     * 把 claim 值转 int ✓（A06 ✓）。
     */
    private static function toInt(mixed $raw): ?int
    {
        if (is_int($raw)) {
            return $raw;
        }
        if (is_float($raw)) {
            return (int) $raw;
        }
        if (is_string($raw) && preg_match('/^-?\d+$/', $raw) === 1) {
            return (int) $raw;
        }
        return null;
    }
}
