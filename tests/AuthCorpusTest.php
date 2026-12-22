<?php

declare(strict_types=1);

namespace PbootAuth\Tests;

use PHPUnit\Framework\TestCase;
use PbootAuth\AuthCode;
use PbootAuth\AuthProvider;
use PbootAuth\Client;
use PbootAuth\Constants;
use PbootAuth\Jwt;
use PbootAuth\Principal;
use PbootAuth\Rules;

use function PbootAuth\b64UrlDecode;
use function PbootAuth\b64UrlEncode;

/**
 * 认证授权语料对照 ✓（A01~A20 ✓）。
 *
 * 与 Go / Java / Python / Rust 跑**同一份语料** ✓。
 */
final class AuthCorpusTest extends TestCase
{
    private const TEST_SECRET = '0123456789abcdef0123456789abcdef0123456789';

    /** @return array<string, mixed> */
    private function corpus(): array
    {
        $raw = file_get_contents(__DIR__ . '/../testdata/auth_corpus.json');
        self::assertIsString($raw);
        $data = json_decode($raw, true);
        self::assertIsArray($data);
        return $data;
    }

    /** 逐条核对**前缀规则** ✓（A02 ✓）。 */
    public function testScheme(): void
    {
        foreach ($this->corpus()['scheme_cases'] as $item) {
            [$scheme, $token] = Rules::parseScheme($item['header'] ?? '');
            self::assertSame($item['expect_scheme'] ?? '', $scheme, $item['id'] . ' 前缀');
            self::assertSame($item['expect_token'] ?? '', $token, $item['id'] . ' 令牌');
        }
    }

    /** 逐条核对**密钥长度门槛** ✓（A03 ✓）。 */
    public function testSecret(): void
    {
        foreach ($this->corpus()['secret_cases'] as $item) {
            self::assertSame(
                (bool) ($item['expect_valid'] ?? false),
                Rules::validateSecret($item['secret'] ?? ''),
                $item['id'] . ' 密钥合法性'
            );
        }
    }

    /** 逐条核对**客户端认证** ✓（A09 ✓）。 */
    public function testClient(): void
    {
        foreach ($this->corpus()['client_cases'] as $item) {
            [$clientId, $secret, $valid] = Rules::parseBasicAuth($item['header'] ?? '');
            self::assertSame($item['expect_client_id'] ?? '', $clientId, $item['id'] . ' client_id');
            self::assertSame($item['expect_secret'] ?? '', $secret, $item['id'] . ' client_secret');
            self::assertSame((bool) ($item['expect_valid'] ?? false), $valid, $item['id'] . ' 解析结果');
        }
    }

    /** 逐条核对**令牌缓存键** ✓（A08 ✓）。 */
    public function testTokenKey(): void
    {
        foreach ($this->corpus()['key_cases'] as $item) {
            $key = Rules::tokenCacheKey(
                $item['tenant_id'] ?? '',
                $item['user_id'] ?? '',
                $item['access_token'] ?? '',
                (bool) ($item['single'] ?? false)
            );
            self::assertSame($item['expect_key'] ?? '', $key, $item['id'] . ' 缓存键');
        }
    }

    /** 逐条核对**客户端有效期回落** ✓（A10 ✓）。 */
    public function testClientValidity(): void
    {
        foreach ($this->corpus()['client_validity_cases'] as $item) {
            $client = new Client(
                'c',
                's',
                (int) ($item['access_token_validity'] ?? 0),
                (int) ($item['refresh_token_validity'] ?? 0)
            );
            self::assertSame(
                (int) ($item['expect_access'] ?? 0),
                $client->effectiveAccessTokenValidity(),
                $item['id'] . ' access 有效期'
            );
            self::assertSame(
                (int) ($item['expect_refresh'] ?? 0),
                $client->effectiveRefreshTokenValidity(),
                $item['id'] . ' refresh 有效期'
            );
        }
    }

    /** 逐条核对**签发** ✓（A05/A19 ✓）。 */
    public function testIssue(): void
    {
        foreach ($this->corpus()['issue_cases'] as $item) {
            $provider = $this->provider();
            [$token, $tokenType] = $provider->issue(
                'u1',
                't1',
                'alice',
                '',
                '',
                '',
                '',
                '',
                $item['token_type'] ?? ''
            );
            self::assertSame($item['expect_token_type'] ?? '', $tokenType, $item['id'] . ' 令牌类型');
            [$code, $claims] = $provider->verify($token);
            self::assertSame(AuthCode::OK, $code, $item['id'] . ' 校验');
            if (!empty($item['expect_has_iat'])) {
                self::assertArrayHasKey(Constants::CLAIM_IAT, $claims);
            }
            if (!empty($item['expect_has_exp'])) {
                self::assertArrayHasKey(Constants::CLAIM_EXP, $claims);
            }
        }
    }

    /** 逐条核对**校验** ✓（A06/A17/A18/A19 ✓）。 */
    public function testVerify(): void
    {
        foreach ($this->corpus()['verify_cases'] as $item) {
            $id = $item['id'];
            $action = $item['action'] ?? '';
            $tokenType = $item['token_type'] ?? '';
            $now = 1700000000;
            $provider = $this->provider($now);

            [$token] = $provider->issue(
                'u1',
                't1',
                'alice',
                'Alice',
                '',
                'admin',
                '',
                '',
                $tokenType
            );

            switch ($action) {
                case 'issue_then_verify':
                    break;
                case 'tamper_signature':
                    $token = $this->tamperSignature($token);
                    break;
                case 'tamper_payload':
                    $token = $this->tamperPayload($token);
                    break;
                case 'expire':
                    $token = Jwt::sign(
                        self::TEST_SECRET,
                        $this->claims($tokenType, 'issuer-1', 'aud-1', $now - 3600, null),
                        $now,
                        3600
                    );
                    break;
                case 'not_yet_valid':
                    $token = Jwt::sign(
                        self::TEST_SECRET,
                        $this->claims($tokenType, 'issuer-1', 'aud-1', $now + 7200, $now + 3600),
                        $now,
                        3600
                    );
                    break;
                case 'wrong_issuer':
                    $token = Jwt::sign(
                        self::TEST_SECRET,
                        $this->claims($tokenType, 'other-issuer', 'aud-1', null, null),
                        $now,
                        3600
                    );
                    break;
                case 'wrong_audience':
                    $token = Jwt::sign(
                        self::TEST_SECRET,
                        $this->claims($tokenType, 'issuer-1', 'other-aud', null, null),
                        $now,
                        3600
                    );
                    break;
                case 'malformed':
                    $token = 'not-a-jwt';
                    break;
                case 'two_segments':
                    $token = 'aaa.bbb';
                    break;
                case 'verify_as_refresh':
                    break;
                case 'revoke_then_verify':
                    $provider->revoke($token);
                    break;
                case 'refresh':
                    break;
                case 'refresh_with_access':
                    break;
                default:
                    self::fail($id . ' 未知 action：' . $action);
            }

            $gotCode = AuthCode::OK;
            $principal = null;
            switch ($action) {
                case 'refresh':
                    [$newToken] = $provider->refresh($token);
                    [$gotCode, , $principal] = $provider->verify($newToken);
                    break;
                case 'refresh_with_access':
                    try {
                        $provider->refresh($token);
                    } catch (\InvalidArgumentException $ex) {
                        $gotCode = AuthCode::INVALID_TOKEN;
                    }
                    break;
                case 'verify_as_refresh':
                    [$gotCode, , $principal] = $provider->verify($token, Constants::TOKEN_TYPE_REFRESH);
                    break;
                default:
                    [$gotCode, , $principal] = $provider->verify($token);
            }

            self::assertSame($item['expect_code'] ?? '', $gotCode, $id . ' 错误码');
            if (!empty($item['expect_principal_null'])) {
                self::assertNull($principal, $id . ' 失败时身份应为 null');
            }
            if (isset($item['expect_user_id']) && $principal !== null) {
                self::assertSame($item['expect_user_id'], $principal->userId, $id . ' user_id');
            }
            if (isset($item['expect_tenant_id']) && $principal !== null) {
                self::assertSame($item['expect_tenant_id'], $principal->tenantId, $id . ' tenant_id');
            }
            if (isset($item['expect_account']) && $principal !== null) {
                self::assertSame($item['expect_account'], $principal->account, $id . ' account');
            }
        }
    }

    /** 造 claim 集合 ✓。 */
    private function claims(
        string $tokenType,
        ?string $issuer,
        ?string $audience,
        ?int $exp,
        ?int $nbf
    ): array {
        $claims = [
            Constants::CLAIM_USER_ID => 'u1',
            Constants::CLAIM_TENANT_ID => 't1',
            Constants::CLAIM_ACCOUNT => 'alice',
            Constants::CLAIM_TOKEN_TYPE => $tokenType,
        ];
        if ($issuer !== null) {
            $claims[Constants::CLAIM_ISS] = $issuer;
        }
        if ($audience !== null) {
            $claims[Constants::CLAIM_AUD] = $audience;
        }
        if ($exp !== null) {
            $claims[Constants::CLAIM_EXP] = $exp;
        }
        if ($nbf !== null) {
            $claims[Constants::CLAIM_NBF] = $nbf;
        }
        return $claims;
    }

    /** 篡改**签名段** ✓（A04 ✓）。 */
    private function tamperSignature(string $token): string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return $token;
        }
        $parts[2] = str_repeat('A', strlen($parts[2]));
        return implode('.', $parts);
    }

    /** 篡改**载荷段** ✓（A04 ✓）—— 结构仍合法 ✓ 但签名对不上 ✓。 */
    private function tamperPayload(string $token): string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return $token;
        }
        $claims = json_decode(b64UrlDecode($parts[1]) ?? '', true);
        if (!is_array($claims)) {
            return $token;
        }
        $claims[Constants::CLAIM_USER_ID] = 'hacked';
        $parts[1] = b64UrlEncode(json_encode($claims, JSON_UNESCAPED_SLASHES));
        return implode('.', $parts);
    }

    /** 逐条核对**权限判定** ✓（A11/A12 ✓）。 */
    public function testAuthz(): void
    {
        foreach ($this->corpus()['authz_cases'] as $item) {
            $id = $item['id'];
            $principal = new Principal('u1', 't1', 'alice', 'Alice', 'r1', $item['role_name'] ?? '', 'd1', 'c1');
            if (isset($item['expr'])) {
                self::assertSame(
                    (bool) ($item['expect_allowed'] ?? false),
                    Rules::authorize($principal, $item['expr']),
                    $id . ' 权限'
                );
            }
            if (isset($item['expect_admin'])) {
                self::assertSame(
                    (bool) $item['expect_admin'],
                    Rules::isAdministrator($principal->roleName),
                    $id . ' 超管'
                );
            }
        }
    }

    /** 逐条核对**豁免** ✓（A14 ✓）。 */
    public function testExempt(): void
    {
        foreach ($this->corpus()['exempt_cases'] as $item) {
            self::assertSame(
                (bool) ($item['expect_exempt'] ?? false),
                Rules::isExempt($item['path'] ?? '', $item['exempt'] ?? []),
                $item['id'] . ' 豁免'
            );
        }
    }

    /** 逐条核对**口令哈希** ✓（A16 ✓）。 */
    public function testPassword(): void
    {
        foreach ($this->corpus()['hash_cases'] as $item) {
            $id = $item['id'];
            $iterations = (int) ($item['iterations'] ?? 0);
            try {
                $hash = Jwt::hashPassword($item['password'] ?? '', $iterations);
            } catch (\InvalidArgumentException $ex) {
                self::assertFalse((bool) ($item['expect_valid'] ?? false), $id . ' 不该成功');
                continue;
            }
            $expectPrefix = (string) ($item['expect_prefix'] ?? '');
            if ($expectPrefix !== '') {
                self::assertStringStartsWith($expectPrefix, $hash, $id . ' 哈希前缀');
            }
            if (isset($item['expect_iterations'])) {
                self::assertStringStartsWith(
                    Constants::PASSWORD_HASH_PREFIX . (int) $item['expect_iterations'] . '$',
                    $hash,
                    $id . ' 迭代次数'
                );
            }
            $verifyPassword = $item['password'] ?? '';
            if (isset($item['verify_password'])) {
                $verifyPassword = $item['verify_password'];
            }
            self::assertSame(
                (bool) ($item['expect_valid'] ?? false),
                Jwt::verifyPassword($hash, $verifyPassword),
                $id . ' 口令校验'
            );
        }
    }

    /** 逐条核对**身份模型** ✓（A07 ✓）。 */
    public function testPrincipal(): void
    {
        foreach ($this->corpus()['principal_cases'] as $item) {
            $id = $item['id'];
            $principal = Principal::fromClaims($item['claims'] ?? []);
            $fields = [
                'expect_user_id' => 'userId',
                'expect_tenant_id' => 'tenantId',
                'expect_account' => 'account',
                'expect_user_name' => 'userName',
                'expect_role_id' => 'roleId',
                'expect_role_name' => 'roleName',
                'expect_dept_id' => 'deptId',
                'expect_client_id' => 'clientId',
            ];
            foreach ($fields as $expect => $property) {
                if (isset($item[$expect])) {
                    self::assertSame($item[$expect], $principal->{$property}, $id . ' ' . $expect);
                }
            }
        }
    }

    /** 核对**默认值与接口** ✓（A01/A05/A10/A13/A15/A20 ✓）。 */
    public function testDefaults(): void
    {
        $def = $this->corpus()['defaults_case'];
        self::assertSame((int) $def['default_access_token_validity'], Constants::DEFAULT_ACCESS_TOKEN_VALIDITY);
        self::assertSame((int) $def['default_refresh_token_validity'], Constants::DEFAULT_REFRESH_TOKEN_VALIDITY);
        self::assertSame((int) $def['default_clock_skew_seconds'], Constants::DEFAULT_CLOCK_SKEW);
        self::assertSame((int) $def['default_password_iterations'], Constants::DEFAULT_PASSWORD_ITERATIONS);
        self::assertSame($def['auth_header'], Constants::AUTH_HEADER);
        self::assertSame($def['auth_header_alias'], Constants::AUTH_HEADER_ALIAS);
        self::assertSame($def['expect_token_cache_prefix'], Constants::TOKEN_CACHE_PREFIX);
    }

    /** 核对**统一错误码集合** ✓（A15 ✓）。 */
    public function testCodeSet(): void
    {
        $set = $this->corpus()['code_set_case'];
        self::assertSame(count($set['expect_codes']), count(AuthCode::CODES));
        foreach ($set['expect_codes'] as $code) {
            self::assertContains($code, AuthCode::CODES);
        }
    }

    /** 核对**取头** ✓（A13 ✓）。 */
    public function testExtractToken(): void
    {
        [$token, $code] = Rules::extractToken('bearer abc', '', '');
        self::assertSame('abc', $token);
        self::assertSame(AuthCode::OK, $code);
        [$token, $code] = Rules::extractToken('', '', 'bearer def');
        self::assertSame('def', $token);
        self::assertSame(AuthCode::OK, $code);
        [, $code] = Rules::extractToken('', '', '');
        self::assertSame(AuthCode::MISSING_TOKEN, $code);
    }

    /** 造 provider ✓。 */
    private function provider(?int $now = null): AuthProvider
    {
        $timeSource = $now === null
            ? static fn(): int => time()
            : static fn(): int => $now;
        return AuthProvider::create(
            self::TEST_SECRET,
            'issuer-1',
            'aud-1',
            Constants::DEFAULT_CLOCK_SKEW,
            true,
            false,
            $timeSource
        );
    }
}
