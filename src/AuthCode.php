<?php

declare(strict_types=1);

namespace PbootAuth;

/**
 * 认证授权的**统一错误码** ✓（A15 ✓）。
 *
 * 业务层只认这套码 ✓ —— 字符串值**跨语言完全一致** ✓（大写下划线 ✓）。
 */
final class AuthCode
{
    /** 通过 ✓（A15/A20 ✓）。 */
    public const OK = 'OK';
    /** 没带令牌 ✓（A13/A15 ✓）。 */
    public const MISSING_TOKEN = 'MISSING_TOKEN';
    /** 前缀不识别 ✓（A02/A15 ✓）。 */
    public const UNKNOWN_SCHEME = 'UNKNOWN_SCHEME';
    /** 令牌结构非法 ✓（A04/A15 ✓）。 */
    public const INVALID_TOKEN = 'INVALID_TOKEN';
    /** 签名不匹配 ✓（A04/A15 ✓）。 */
    public const INVALID_SIGNATURE = 'INVALID_SIGNATURE';
    /** 已过期 ✓（A06/A15 ✓）。 */
    public const EXPIRED = 'EXPIRED';
    /** 还没生效 ✓（A06/A15 ✓）。 */
    public const NOT_YET_VALID = 'NOT_YET_VALID';
    /** 签发者不符 ✓（A06/A15 ✓）。 */
    public const INVALID_ISSUER = 'INVALID_ISSUER';
    /** 受众不符 ✓（A06/A15 ✓）。 */
    public const INVALID_AUDIENCE = 'INVALID_AUDIENCE';
    /** 客户端认证失败 ✓（A09/A15 ✓）。 */
    public const INVALID_CLIENT = 'INVALID_CLIENT';
    /** 权限不足 ✓（A11/A15 ✓）。 */
    public const FORBIDDEN = 'FORBIDDEN';

    /** 全部统一错误码 ✓（A15 ✓ —— 集合跨语言一致 ✓）。 */
    public const CODES = [
        self::OK,
        self::MISSING_TOKEN,
        self::UNKNOWN_SCHEME,
        self::INVALID_TOKEN,
        self::INVALID_SIGNATURE,
        self::EXPIRED,
        self::NOT_YET_VALID,
        self::INVALID_ISSUER,
        self::INVALID_AUDIENCE,
        self::INVALID_CLIENT,
        self::FORBIDDEN,
    ];
}
