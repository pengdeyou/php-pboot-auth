<?php

declare(strict_types=1);

namespace PbootAuth;

/**
 * 认证授权的**统一常量** ✓。
 *
 * 常量值跨语言完全一致 ✓ —— 五语言共用同一份语料才能对照 ✓。
 */
final class Constants
{
    // ── 前缀 ✓（A02 ✓）───────────────────────────────
    public const SCHEME_BEARER = 'bearer';
    public const SCHEME_CRYPTO = 'crypto';
    public const SCHEME_LENGTH = 6;
    public const AUTH_LENGTH = 7;

    // ── 头 ✓（A13 ✓）────────────────────────────────
    public const AUTH_HEADER = 'Authorization';
    public const AUTH_HEADER_ALIAS = 'Macro-Auth';

    // ── 门槛与默认值 ✓────────────────────────────────
    public const MIN_SECRET_LENGTH = 32;
    public const DEFAULT_ACCESS_TOKEN_VALIDITY = 3600;
    public const DEFAULT_REFRESH_TOKEN_VALIDITY = 604800;
    public const DEFAULT_CLOCK_SKEW = 30;
    public const DEFAULT_PASSWORD_ITERATIONS = 10000;
    public const MIN_PASSWORD_ITERATIONS = 1000;
    public const PASSWORD_HASH_PREFIX = 'pbkdf2-sha256$';
    public const TOKEN_CACHE_PREFIX = 'j:token::token:state:';
    public const PASSWORD_SALT_LENGTH = 16;
    public const PASSWORD_HASH_LENGTH = 32;

    // ── 令牌类型 ✓（A19 ✓）────────────────────────────
    public const TOKEN_TYPE_ACCESS = 'access_token';
    public const TOKEN_TYPE_REFRESH = 'refresh_token';

    // ── claim 名 ✓（A07 ✓）────────────────────────────
    public const CLAIM_USER_ID = 'user_id';
    public const CLAIM_TENANT_ID = 'tenant_id';
    public const CLAIM_ACCOUNT = 'account';
    public const CLAIM_USER_NAME = 'user_name';
    public const CLAIM_ROLE_ID = 'role_id';
    public const CLAIM_ROLE_NAME = 'role_name';
    public const CLAIM_DEPT_ID = 'dept_id';
    public const CLAIM_CLIENT_ID = 'client_id';
    public const CLAIM_TOKEN_TYPE = 'token_type';
    public const CLAIM_IAT = 'iat';
    public const CLAIM_EXP = 'exp';
    public const CLAIM_NBF = 'nbf';
    public const CLAIM_ISS = 'iss';
    public const CLAIM_AUD = 'aud';

    /** 缺失 user_id 时的默认值 ✓（A07 ✓ —— 与 `kernel-secure` 的 `getUserId()` 一致 ✓）。 */
    public const DEFAULT_USER_ID = '-1';
}
