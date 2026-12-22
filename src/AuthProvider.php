<?php

declare(strict_types=1);

namespace PbootAuth;

/**
 * **认证抽象接口** ✓（A01 ✓）+ **内存 provider** ✓（A17 ✓ —— 撤销表在内存 ✓）。
 */
final class AuthProvider
{
    private string $secret;
    private string $issuer;
    private string $audience;
    private int $clockSkew;
    private bool $requireExpiration;
    private bool $singleTokenMode;
    /** @var callable(): int */
    private $timeSource;
    /** @var array<string, bool> */
    private array $revoked = [];

    private function __construct(
        string $secret,
        string $issuer,
        string $audience,
        int $clockSkew,
        bool $requireExpiration,
        bool $singleTokenMode,
        callable $timeSource
    ) {
        $this->secret = $secret;
        $this->issuer = $issuer;
        $this->audience = $audience;
        $this->clockSkew = $clockSkew;
        $this->requireExpiration = $requireExpiration;
        $this->singleTokenMode = $singleTokenMode;
        $this->timeSource = $timeSource;
    }

    /**
     * 造 provider ✓ —— **密钥不足 32 字节直接失败** ✓（A03 ✓）。
     */
    public static function create(
        string $secret,
        string $issuer = '',
        string $audience = '',
        int $clockSkew = Constants::DEFAULT_CLOCK_SKEW,
        bool $requireExpiration = true,
        bool $singleTokenMode = false,
        ?callable $timeSource = null
    ): self {
        if (!Rules::validateSecret($secret)) {
            throw new \InvalidArgumentException('auth: secret too short');
        }
        return new self(
            $secret,
            $issuer,
            $audience,
            $clockSkew <= 0 ? Constants::DEFAULT_CLOCK_SKEW : $clockSkew,
            $requireExpiration,
            $singleTokenMode,
            $timeSource ?? static fn(): int => time()
        );
    }

    /** 当前秒级时刻 ✓。 */
    private function now(): int
    {
        return ($this->timeSource)();
    }

    /**
     * 签发令牌 ✓（A05/A19 ✓）。
     *
     * @return array{0: string, 1: string, 2: int} 令牌 + 类型 + 有效期 ✓
     */
    public function issue(
        string $userId = '',
        string $tenantId = '',
        string $account = '',
        string $userName = '',
        string $roleId = '',
        string $roleName = '',
        string $deptId = '',
        string $clientId = '',
        string $tokenType = ''
    ): array {
        if ($tokenType === '') {
            $tokenType = Constants::TOKEN_TYPE_ACCESS;
        }
        if ($tokenType !== Constants::TOKEN_TYPE_ACCESS && $tokenType !== Constants::TOKEN_TYPE_REFRESH) {
            throw new \InvalidArgumentException('auth: invalid token type');
        }
        $validity = $tokenType === Constants::TOKEN_TYPE_REFRESH
            ? Constants::DEFAULT_REFRESH_TOKEN_VALIDITY
            : Constants::DEFAULT_ACCESS_TOKEN_VALIDITY;
        $claims = [
            Constants::CLAIM_USER_ID => $userId,
            Constants::CLAIM_TENANT_ID => $tenantId,
            Constants::CLAIM_ACCOUNT => $account,
            Constants::CLAIM_USER_NAME => $userName,
            Constants::CLAIM_ROLE_ID => $roleId,
            Constants::CLAIM_ROLE_NAME => $roleName,
            Constants::CLAIM_DEPT_ID => $deptId,
            Constants::CLAIM_CLIENT_ID => $clientId,
            Constants::CLAIM_TOKEN_TYPE => $tokenType,
        ];
        if ($this->issuer !== '') {
            $claims[Constants::CLAIM_ISS] = $this->issuer;
        }
        if ($this->audience !== '') {
            $claims[Constants::CLAIM_AUD] = $this->audience;
        }
        $token = Jwt::sign($this->secret, $claims, $this->now(), $validity);
        return [$token, $tokenType, $validity];
    }

    /**
     * 校验令牌 ✓（A06/A17/A19 ✓）。
     *
     * @return array{0: string, 1: array<string, mixed>|null, 2: Principal|null} 码 + 载荷 + 身份 ✓
     */
    public function verify(string $token, string $expectType = ''): array
    {
        if ($token === '') {
            return [AuthCode::MISSING_TOKEN, null, null];
        }
        if (($this->revoked[$token] ?? false) === true) {
            // 撤销 → `INVALID_SIGNATURE` ✓ —— **不是** `EXPIRED` ✓（A17 ✓）
            return [AuthCode::INVALID_SIGNATURE, null, null];
        }
        [$code, $claims] = Jwt::verify(
            $this->secret,
            $token,
            $this->now(),
            $this->clockSkew,
            $this->issuer,
            $this->audience,
            $this->requireExpiration
        );
        if ($code !== AuthCode::OK) {
            return [$code, null, null];
        }
        if ($expectType !== '') {
            $tokenType = Principal::claimString($claims, Constants::CLAIM_TOKEN_TYPE);
            if ($tokenType === '') {
                // 缺 `token_type` → 视为 access ✓（A19 ✓ 向后兼容 ✓）
                $tokenType = Constants::TOKEN_TYPE_ACCESS;
            }
            if ($tokenType !== $expectType) {
                // 类型不符 → `INVALID_TOKEN` ✓ —— **不是** `INVALID_SIGNATURE` ✓（A19 ✓）
                return [AuthCode::INVALID_TOKEN, null, null];
            }
        }
        return [AuthCode::OK, $claims, Principal::fromClaims($claims)];
    }

    /**
     * 判定权限 ✓（A11 ✓）。
     */
    public function authorize(?Principal $principal, string $expr): bool
    {
        return Rules::authorize($principal, $expr);
    }

    /**
     * 撤销令牌 ✓（A17 ✓ —— 幂等 ✓）。
     */
    public function revoke(string $token): void
    {
        if ($token === '') {
            return;
        }
        $this->revoked[$token] = true;
    }

    /**
     * 用 refresh token 换 access token ✓（A18 ✓）。
     *
     * @return array{0: string, 1: string, 2: int} 新令牌 + 类型 + 有效期 ✓
     */
    public function refresh(string $refreshToken): array
    {
        [$code, $claims, $principal] = $this->verify($refreshToken, Constants::TOKEN_TYPE_REFRESH);
        if ($code !== AuthCode::OK || $principal === null) {
            throw new \InvalidArgumentException('auth: refresh failed ' . $code);
        }
        $newClaims = [
            Constants::CLAIM_USER_ID => $principal->userId,
            Constants::CLAIM_TENANT_ID => $principal->tenantId,
            Constants::CLAIM_ACCOUNT => $principal->account,
            Constants::CLAIM_USER_NAME => $principal->userName,
            Constants::CLAIM_ROLE_ID => $principal->roleId,
            Constants::CLAIM_ROLE_NAME => $principal->roleName,
            Constants::CLAIM_DEPT_ID => $principal->deptId,
            Constants::CLAIM_CLIENT_ID => $principal->clientId,
            Constants::CLAIM_TOKEN_TYPE => Constants::TOKEN_TYPE_ACCESS,
        ];
        if ($this->issuer !== '') {
            $newClaims[Constants::CLAIM_ISS] = $this->issuer;
        }
        if ($this->audience !== '') {
            $newClaims[Constants::CLAIM_AUD] = $this->audience;
        }
        $token = Jwt::sign(
            $this->secret,
            $newClaims,
            $this->now(),
            Constants::DEFAULT_ACCESS_TOKEN_VALIDITY
        );
        return [$token, Constants::TOKEN_TYPE_ACCESS, Constants::DEFAULT_ACCESS_TOKEN_VALIDITY];
    }

    /**
     * 造**令牌缓存键** ✓（A08 ✓ —— 尊重单点模式配置 ✓）。
     */
    public function tokenCacheKey(?Principal $principal, string $accessToken): string
    {
        return Rules::tokenCacheKey(
            $principal?->tenantId ?? '',
            $principal?->userId ?? '',
            $accessToken,
            $this->singleTokenMode
        );
    }
}
