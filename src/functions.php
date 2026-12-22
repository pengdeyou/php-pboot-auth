<?php

declare(strict_types=1);

namespace PbootAuth;

/**
 * 认证授权的**辅助函数** ✓ —— 集中在这里 ✓（避免一文件一类约束下的散落 ✓）。
 */

/**
 * Base64URL **无填充** 编码 ✓（A04 ✓）。
 */
function b64UrlEncode(string $data): string
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

/**
 * Base64URL **无填充** 解码 ✓（A04 ✓）。
 */
function b64UrlDecode(string $data): ?string
{
    $decoded = base64_decode(strtr($data, '-_', '+/'), true);
    return $decoded === false ? null : $decoded;
}

/**
 * 算 **HS256** 签名 ✓（A04 ✓）。
 */
function hmacSha256(string $secret, string $data): string
{
    return hash_hmac('sha256', $data, $secret, true);
}

/**
 * 算 **PBKDF2-HMAC-SHA256** ✓（A16 ✓）。
 */
function pbkdf2Sha256(string $password, string $salt, int $iterations, int $keyLength): string
{
    return hash_pbkdf2('sha256', $password, $salt, $iterations, $keyLength, true);
}
