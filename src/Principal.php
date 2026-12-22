<?php

declare(strict_types=1);

namespace PbootAuth;

/**
 * **统一身份模型** ✓（A07 ✓）。
 *
 * 字段名与 claim 名**一一对应** ✓ —— 五语言字段顺序与含义一致 ✓。
 */
final class Principal
{
    public string $userId;
    public string $tenantId;
    public string $account;
    public string $userName;
    public string $roleId;
    public string $roleName;
    public string $deptId;
    public string $clientId;

    public function __construct(
        string $userId = '',
        string $tenantId = '',
        string $account = '',
        string $userName = '',
        string $roleId = '',
        string $roleName = '',
        string $deptId = '',
        string $clientId = ''
    ) {
        $this->userId = $userId;
        $this->tenantId = $tenantId;
        $this->account = $account;
        $this->userName = $userName;
        $this->roleId = $roleId;
        $this->roleName = $roleName;
        $this->deptId = $deptId;
        $this->clientId = $clientId;
    }

    /**
     * 由**载荷**造身份 ✓（A07 ✓）。
     *
     * 规则 ✓：`user_id` **缺失时取 `-1`** ✓ —— 其余缺失 claim **取空串** ✓ —— 不是 `null` ✓ 不是 `"null"` ✓。
     *
     * @param array<string, mixed>|null $claims 载荷 ✓（可空 ✓）
     */
    public static function fromClaims(?array $claims): self
    {
        $claims = $claims ?? [];
        $userId = self::claimString($claims, Constants::CLAIM_USER_ID);
        if ($userId === '') {
            $userId = Constants::DEFAULT_USER_ID;
        }
        return new self(
            $userId,
            self::claimString($claims, Constants::CLAIM_TENANT_ID),
            self::claimString($claims, Constants::CLAIM_ACCOUNT),
            self::claimString($claims, Constants::CLAIM_USER_NAME),
            self::claimString($claims, Constants::CLAIM_ROLE_ID),
            self::claimString($claims, Constants::CLAIM_ROLE_NAME),
            self::claimString($claims, Constants::CLAIM_DEPT_ID),
            self::claimString($claims, Constants::CLAIM_CLIENT_ID)
        );
    }

    /**
     * 取**字符串 claim** ✓（A07 ✓ —— 缺失取空串 ✓）。
     *
     * @param array<string, mixed> $claims 载荷 ✓
     */
    public static function claimString(array $claims, string $key): string
    {
        $value = $claims[$key] ?? null;
        return is_string($value) ? $value : '';
    }
}
