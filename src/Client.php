<?php

declare(strict_types=1);

namespace PbootAuth;

/**
 * **客户端详情** ✓（A10 ✓ —— 与 `kernel-secure` 的 `ClientDetails` 一致 ✓）。
 */
final class Client
{
    private string $clientId;
    private string $clientSecret;
    private int $accessTokenValidity;
    private int $refreshTokenValidity;

    public function __construct(
        string $clientId = '',
        string $clientSecret = '',
        int $accessTokenValidity = 0,
        int $refreshTokenValidity = 0
    ) {
        $this->clientId = $clientId;
        $this->clientSecret = $clientSecret;
        $this->accessTokenValidity = $accessTokenValidity;
        $this->refreshTokenValidity = $refreshTokenValidity;
    }

    /** 客户端 ID ✓。 */
    public function clientId(): string
    {
        return $this->clientId;
    }

    /** 客户端密钥 ✓。 */
    public function clientSecret(): string
    {
        return $this->clientSecret;
    }

    /** 实际生效的 access token 有效期 ✓（A10 ✓ —— **≤ 0 回落默认** ✓）。 */
    public function effectiveAccessTokenValidity(): int
    {
        return $this->accessTokenValidity <= 0
            ? Constants::DEFAULT_ACCESS_TOKEN_VALIDITY
            : $this->accessTokenValidity;
    }

    /** 实际生效的 refresh token 有效期 ✓（A10 ✓ —— **≤ 0 回落默认** ✓）。 */
    public function effectiveRefreshTokenValidity(): int
    {
        return $this->refreshTokenValidity <= 0
            ? Constants::DEFAULT_REFRESH_TOKEN_VALIDITY
            : $this->refreshTokenValidity;
    }

    /**
     * 比对**客户端凭据** ✓（A09 ✓）—— **常量时间**比较 ✓。
     */
    public function matches(string $clientId, string $clientSecret): bool
    {
        return Rules::constantTimeEquals($clientId, $this->clientId)
            && Rules::constantTimeEquals($clientSecret, $this->clientSecret);
    }
}
