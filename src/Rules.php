<?php

declare(strict_types=1);

namespace PbootAuth;

/**
 * 认证授权的**纯规则函数** ✓ —— 五语言必须逐字一致 ✓。
 */
final class Rules
{
    /**
     * 解析**令牌前缀** ✓（A02 ✓）。
     *
     * 规则 ✓：首尾空白**先裁掉** ✓（A13 ✓）· 只看**前 6 个字符** ✓ 转小写比较 ✓ ·
     * 长度必须 **> 7** ✓ → `bearer` ✗ `bearer ` ✗ · **裸令牌不识别** ✓。
     *
     * @return array{0: string, 1: string} 前缀 + 令牌 ✓ —— 不识别时两段都是**空串** ✓
     */
    public static function parseScheme(?string $header): array
    {
        $value = trim((string) $header);
        if (strlen($value) <= Constants::AUTH_LENGTH) {
            return ['', ''];
        }
        $head = strtolower(substr($value, 0, Constants::SCHEME_LENGTH));
        if ($head === Constants::SCHEME_BEARER) {
            return [Constants::SCHEME_BEARER, substr($value, Constants::AUTH_LENGTH)];
        }
        if ($head === Constants::SCHEME_CRYPTO) {
            return [Constants::SCHEME_CRYPTO, substr($value, Constants::AUTH_LENGTH)];
        }
        return ['', ''];
    }

    /**
     * 从请求里**取令牌** ✓（A13 ✓）—— **头优先于查询参数** ✓。
     *
     * @return array{0: string, 1: string} 令牌 + 统一码 ✓ —— 取不到 → `MISSING_TOKEN` ✓
     */
    public static function extractToken(?string $header, ?string $alias, ?string $query): array
    {
        $raw = trim((string) $header);
        if ($raw === '') {
            $raw = trim((string) $alias);
        }
        if ($raw === '') {
            $raw = trim((string) $query);
        }
        if ($raw === '') {
            return ['', AuthCode::MISSING_TOKEN];
        }
        $parsed = self::parseScheme($raw);
        if ($parsed[1] === '') {
            return ['', AuthCode::UNKNOWN_SCHEME];
        }
        return [$parsed[1], AuthCode::OK];
    }

    /**
     * 校验**签名密钥长度** ✓（A03 ✓）—— **按 UTF-8 字节数**算 ✓。
     */
    public static function validateSecret(?string $secret): bool
    {
        if ($secret === null) {
            return false;
        }
        return strlen($secret) >= Constants::MIN_SECRET_LENGTH;
    }

    /**
     * 造**令牌缓存键** ✓（A08 ✓）—— 租户为空时**省略整段** ✓。
     */
    public static function tokenCacheKey(
        ?string $tenantId,
        ?string $userId,
        ?string $accessToken,
        bool $single
    ): string {
        $key = Constants::TOKEN_CACHE_PREFIX;
        if ($tenantId !== null && $tenantId !== '') {
            $key = $tenantId . ':' . $key;
        }
        return $single ? $key . (string) $userId : $key . (string) $accessToken;
    }

    /**
     * 判定**是否超管** ✓（A12 ✓）—— **子串匹配** ✓ **大小写敏感** ✓。
     */
    public static function isAdministrator(?string $roleName): bool
    {
        return $roleName !== null && str_contains($roleName, 'admin');
    }

    /**
     * 判定**是否豁免** ✓（A14 ✓）—— **纯字符串前缀** ✓ **大小写敏感** ✓。
     *
     * @param array<int, string> $exempt 豁免前缀列表 ✓（空 → **不豁免任何** ✓）
     */
    public static function isExempt(?string $path, array $exempt): bool
    {
        if ($path === null) {
            return false;
        }
        foreach ($exempt as $prefix) {
            if ($prefix !== '' && str_starts_with($path, $prefix)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 解析 **Basic** 客户端认证头 ✓（A09 ✓）。
     *
     * 规则 ✓：前缀 `Basic ` ✓ —— **兼容 `Basic%20`** ✓ · Base64 解出的原文必须是
     * `clientId:clientSecret` ✓ · **没有冒号** → 非法 ✓ · `clientId` **为空** → 非法 ✓。
     *
     * @return array{0: string, 1: string, 2: bool} clientId + secret + 是否合法 ✓
     */
    public static function parseBasicAuth(?string $header): array
    {
        $value = trim((string) $header);
        if (str_starts_with($value, 'Basic%20')) {
            $value = 'Basic ' . substr($value, strlen('Basic%20'));
        }
        if (!str_starts_with($value, 'Basic ')) {
            return ['', '', false];
        }
        $encoded = trim(substr($value, strlen('Basic ')));
        $decoded = base64_decode($encoded, true);
        if ($decoded === false) {
            return ['', '', false];
        }
        $pos = strpos($decoded, ':');
        // **strpos 找不到返回 false** ✗ → 必须用 `=== false` 判 ✓（不能当 0 用 ✓）
        if ($pos === false) {
            return ['', '', false];
        }
        $clientId = substr($decoded, 0, $pos);
        $clientSecret = substr($decoded, $pos + 1);
        if ($clientId === '') {
            return ['', '', false];
        }
        return [$clientId, $clientSecret, true];
    }

    /**
     * 判定**权限** ✓（A11 ✓）。
     *
     * 规则 ✓：只支持 `hasRole('x')` ✓ `hasAuthority('x')` ✓ `permitAll` ✓ ·
     * `hasRole` → 身份 `role_name` **包含**即通过 ✓（子串 ✓）· 多角色用 `,` 分隔 ✓ ·
     * `permitAll` → **恒通过** ✓ · **未知表达式 → 不通过** ✓ · 表达式**大小写敏感** ✓。
     */
    public static function authorize(?Principal $principal, ?string $expr): bool
    {
        $expression = trim((string) $expr);
        if ($expression === '') {
            return false;
        }
        if ($expression === 'permitAll') {
            return true;
        }
        $roles = self::parseRoleExpr($expression);
        if ($roles === null) {
            return false;
        }
        if ($principal === null) {
            return false;
        }
        foreach ($roles as $role) {
            if ($role !== '' && str_contains($principal->roleName, $role)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 解析 `hasRole(...)` / `hasAuthority(...)` ✓（A11 ✓）。
     *
     * @return array<int, string>|null 角色列表 ✓ —— **未知形式 → null** ✓
     */
    private static function parseRoleExpr(string $expr): ?array
    {
        if (str_starts_with($expr, 'hasRole(')) {
            $body = substr($expr, strlen('hasRole('));
        } elseif (str_starts_with($expr, 'hasAuthority(')) {
            $body = substr($expr, strlen('hasAuthority('));
        } else {
            return null;
        }
        if (!str_ends_with($body, ')')) {
            return null;
        }
        $body = trim(substr($body, 0, -1));
        if ($body === '') {
            return null;
        }
        $roles = [];
        // **每个元素各自去引号** ✓ —— 不能整体去 ✓（`'a','b'` 整体去会留下 `a','b` ✓）
        foreach (explode(',', $body) as $part) {
            $role = trim($part);
            $role = trim($role, "'\"");
            $roles[] = $role;
        }
        return $roles;
    }

    /**
     * **常量时间**比较 ✓（A09/A16 ✓ —— 防时序攻击 ✓）。
     */
    public static function constantTimeEquals(?string $a, ?string $b): bool
    {
        if ($a === null || $b === null) {
            return $a === $b;
        }
        return hash_equals($a, $b);
    }
}
