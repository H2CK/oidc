<?php

namespace OCA\OIDCIdentityProvider\Tests\Unit\Util;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use DomainException;
use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\SignatureInvalidException;
use InvalidArgumentException;
use OC\AppFramework\Utility\TimeFactory;
use UnexpectedValueException;

use OCA\OIDCIdentityProvider\AppInfo\Application;
use OC\Authentication\Token\IProvider as TokenProvider;
use OC\Group\Group;
use OC\Security\SecureRandom;
use OC\User\User;
use OCA\OIDCIdentityProvider\Db\AccessToken;
use OCA\OIDCIdentityProvider\Db\BackChannelSessionMapper;
use OCA\OIDCIdentityProvider\Db\Client;
use OCA\DAV\CardDAV\Converter;
use OCA\OIDCIdentityProvider\Util\JwtGenerator;
use OCA\OIDCIdentityProvider\Exceptions\JwtCreationErrorException;
use OCA\OIDCIdentityProvider\Service\CustomClaimService;
use OCA\OIDCIdentityProvider\Service\CredentialService;
use OCA\OIDCIdentityProvider\Db\CustomClaimMapper;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\RedirectUriMapper;
use OCP\Accounts\PropertyDoesNotExistException;
use OCP\IRequest;
use OCP\IUser;
use OCP\IUserSession;
use OCP\IUserManager;
use OCP\IGroupManager;
use OCP\Group\ISubAdmin;
use OCP\Server;
use OCP\IURLGenerator;
use OCP\Security\ICredentialsManager;
use OCP\Config\IUserConfig;
use OCP\IConfig;
use OCP\IDBConnection;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\AppFramework\Services\IAppConfig;
use OCP\Security\ICrypto;
use OCP\Security\ISecureRandom;
use OCP\Accounts\IAccount;
use OCP\Accounts\IAccountProperty;
use OCP\Accounts\IAccountManager;
use Psr\Log\LoggerInterface;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\L10N\IFactory AS L10nFactory;

class JwtGeneratorTest extends TestCase {
        /** @var JwtGenerator */
        protected $generator;
        private BackChannelSessionMapper $backChannelSessionMapper;
        /** @var \PHPUnit\Framework\MockObject\MockObject|ICrypto */
        private $crypto;
        /** @var \PHPUnit\Framework\MockObject\MockObject|TokenProvider */
        private $tokenProvider;
        /** @var \PHPUnit\Framework\MockObject\MockObject|ISecureRandom */
        private $secureRandom;
        /** @var \PHPUnit\Framework\MockObject\MockObject|ITimeFactory */
        private $time;
        /** @var \PHPUnit\Framework\MockObject\MockObject|IUserManager */
        private $userManager;
        /** @var \PHPUnit\Framework\MockObject\MockObject|IGroupManager */
        private $groupManager;
        /** @var \PHPUnit\Framework\MockObject\MockObject|ISubAdmin */
        private $subAdminManager;
        /** @var \PHPUnit\Framework\MockObject\MockObject|IAccountManager */
        private $accountManager;
        /** @var \PHPUnit\Framework\MockObject\MockObject|ICredentialsManager */
        private $credentialsManager;
        /** @var \PHPUnit\Framework\MockObject\MockObject|IURLGenerator */
        private $urlGenerator;
        /** @var \PHPUnit\Framework\MockObject\MockObject|IAppConfig */
        private $appConfig;
        /** @var \PHPUnit\Framework\MockObject\MockObject|IUserConfig */
        private $userConfig;
        /** @var \PHPUnit\Framework\MockObject\MockObject|IConfig */
        private $config;
        /** @var \PHPUnit\Framework\MockObject\MockObject|CustomClaimMapper  */
        private $customClaimMapper;
        /** @var \PHPUnit\Framework\MockObject\MockObject|CustomClaimService */
        private $customClaimService;
        /** @var CredentialService */
        private $credentialService;
        /** @var LoggerInterface */
        private $logger;
        /** @var IEventDispatcher */
        private $eventDispatcher;
        /** @var IDBConnection */
        private $db;
        /** @var \PHPUnit\Framework\MockObject\MockObject|RedirectUriMapper  */
        private $redirectUriMapper;
        /** @var \PHPUnit\Framework\MockObject\MockObject|ClientMapper  */
        private $clientMapper;
        /** @var \PHPUnit\Framework\MockObject\MockObject|IL10NFactory */
        private $lFactory;

    public function setUp(): void {
        $this->db = $this->createMock(IDBConnection::class);
        $this->crypto = $this->createMock(ICrypto::class);
        $this->tokenProvider = Server::get(TokenProvider::class);
        $this->secureRandom = Server::get(SecureRandom::class);
        $this->time = Server::get(TimeFactory::class);
        $this->userManager = $this->createMock(IUserManager::class);
        $this->groupManager = $this->createMock(IGroupManager::class);
        $this->subAdminManager = $this->createMock(ISubAdmin::class);
        $this->accountManager = $this->createMock(IAccountManager::class);
        $this->urlGenerator = $this->createMock(IURLGenerator::class);
        $this->appConfig = $this->createMock(IAppConfig::class);
        $this->userConfig = $this->createMock(IUserConfig::class);
        $this->config = $this->createMock(IConfig::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        // Create redirectUriMapper mock and call constructor with arguments
        $this->redirectUriMapper = $this->createMock(RedirectUriMapper::class);
        $reflection = new \ReflectionClass(RedirectUriMapper::class);
        $constructor = $reflection->getConstructor();
        $constructor->invoke($this->redirectUriMapper, $this->db, $this->time, $this->appConfig);

        // avoid the circular constructor dependency by creating one mock without running its constructor
        $this->clientMapper = $this->createMock(ClientMapper::class);

        // now construct the customClaimMapper with the clientMapper mock
        // Create customClaimMapper mock and call constructor with arguments
        $this->customClaimMapper = $this->createMock(CustomClaimMapper::class);
        $reflection2 = new \ReflectionClass(CustomClaimMapper::class);
        $constructor2 = $reflection2->getConstructor();
        $constructor2->invoke($this->customClaimMapper, $this->db, $this->logger);
        $this->lFactory = $this->createMock(l10NFactory::class);
        $this->customClaimService = new CustomClaimService(
            $this->customClaimMapper,
            $this->userManager,
            $this->groupManager,
            $this->subAdminManager,
            $this->accountManager,
            $this->logger,
            $this->config,
            $this->lFactory
        );
        $this->credentialsManager = $this->createMock(ICredentialsManager::class);
        $this->credentialService = new CredentialService(
            $this->credentialsManager,
            $this->appConfig,
            $this->logger
        );
        $this->eventDispatcher = $this->createMock(IEventDispatcher::class);

        $this->backChannelSessionMapper = $this->createMock(BackChannelSessionMapper::class);
        $this->generator = new JwtGenerator(
            $this->crypto,
            $this->tokenProvider,
            $this->secureRandom,
            $this->time,
            $this->userManager,
            $this->groupManager,
            $this->accountManager,
            $this->urlGenerator,
            $this->appConfig,
            $this->userConfig,
            $this->config,
            $this->customClaimService,
            $this->credentialService,
            $this->logger,
            $this->backChannelSessionMapper
        );
    }

    public static function backChannelIssuanceCases(): array {
        return [
            'configured RP and browser SID' => [true, 'session-id-123'],
            'RP without Back-Channel Logout' => [false, 'session-id-123'],
            'configured RP without browser SID' => [true, null],
        ];
    }

    #[DataProvider('backChannelIssuanceCases')]
    public function testGenerateIdToken(bool $backChannelConfigured, ?string $sid): void {
        // Prepare key material for test
        $config = array(
            "digest_alg" => 'sha512',
            "private_key_bits" => 4096,
            "private_key_type" => OPENSSL_KEYTYPE_RSA
        );
        $keyPair = openssl_pkey_new($config);
        $privateKey = null;
        openssl_pkey_export($keyPair, $privateKey);
        $keyDetails = openssl_pkey_get_details($keyPair);
        $publicKey = $keyDetails['key'];
        $modulus = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($keyDetails['rsa']['n']));
        $exponent = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($keyDetails['rsa']['e']));
        $kid = $this->guidv4();

        // Mock necessary methods
        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(function($key, $default = '') use ($privateKey, $publicKey, $modulus, $exponent, $kid) {
                $map = [
                    'dynamic_client_registration' => 'true',
                    'expire_time' => '3600',
                    'integrate_avatar' => 'id_token',
                    'overwrite_email_verified' => 'true',
                    'private_key' => $privateKey,
                    'public_key' => $publicKey,
                    'public_key_n' => $modulus,
                    'public_key_e' => $exponent,
                    'kid' => $kid,
                ];
                return $map[$key] ?? $default;
            });
        $this->credentialsManager
            ->method('retrieve')
            ->willReturn($privateKey);

        // Create a mock user
        $testEmail = 'testuser@example.com';
        $mockUser = $this->createMock(IUser::class);
        $mockUser->method('getEMailAddress')->willReturn($testEmail);
        $mockUser->method('getQuota')->willReturn('1000000');
        $this->userManager
            ->method('get')
            ->willReturn($mockUser);

        $this->groupManager
            ->method('getUserGroups')
            ->willReturn([]);

        // Create mock account and account properties
        $mockAccount = $this->createMock(IAccount::class);
        $mockAccountProperty = $this->createMock(IAccountProperty::class);
        $mockAccountProperty->method('getValue')->willReturn('');

        $mockDisplayNameProperty = $this->createMock(IAccountProperty::class);
        $mockDisplayNameProperty->method('getValue')->willReturn('Test User');

        // Special handling for email property
        $mockEmailProperty = $this->createMock(IAccountProperty::class);
        $mockEmailProperty->method('getValue')->willReturn($testEmail);

        $mockWebsiteProperty = $this->createMock(IAccountProperty::class);
        $mockWebsiteProperty->method('getValue')->willReturn('https://example.test');

        $mockAccount
            ->method('getProperty')
            ->willReturnCallback(function($prop) use ($mockDisplayNameProperty, $mockEmailProperty, $mockWebsiteProperty, $mockAccountProperty) {
                if ($prop === IAccountManager::PROPERTY_DISPLAYNAME) {
                    return $mockDisplayNameProperty;
                }
                if ($prop === IAccountManager::PROPERTY_EMAIL) {
                    return $mockEmailProperty;
                }
                if ($prop === IAccountManager::PROPERTY_WEBSITE) {
                    return $mockWebsiteProperty;
                }
                return $mockAccountProperty;
            });
        $this->accountManager
            ->method('getAccount')
            ->willReturn($mockAccount);

        $user_id = '34';
        $this->userConfig->method('getValueString')
            ->with($user_id, 'oidc', 'restrict_user_information', 'no')
            ->willReturn('website');
        $protocol = 'https';
        $issuer = 'issuer.url';
        $scope = 'openid profile email roles';

        $client = new Client('TEST', 'http://redirect.uri/callback', 'RS256', 'confidential', 'code', 'jwt', false);
        $client->setClientIdentifier('TESTCLIENTIDENTIFIER');
        $client->setId(1);

        $code = $this->secureRandom->generate(128, ISecureRandom::CHAR_UPPER.ISecureRandom::CHAR_LOWER.ISecureRandom::CHAR_DIGITS);
        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId($user_id);
        $accessToken->setHashedCode(hash('sha512', $code));
        $accessToken->setScope(substr($scope, 0, 128));
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $accessToken->setRefreshed($this->time->getTime());
        $accessToken->setNonce('12345678');
        $accessToken->setSid($sid);
        if ($backChannelConfigured) {
            $client->setBackchannelLogoutUri('https://rp.example.test/logout');
        }
        if ($backChannelConfigured && $sid !== null) {
            $this->backChannelSessionMapper->expects($this->exactly(2))
                ->method('remember')->with($user_id, $client->getId(), $sid, $protocol . '://' . $issuer);
        } else {
            $this->backChannelSessionMapper->expects($this->never())->method('remember');
        }

        // Execute test
        $result = $this->generator->generateIdToken(
            $accessToken,
            $client,
            $protocol,
            $issuer,
            false
        );

        // Decode received JWT
        $oidcKey = [
            'kty' => 'RSA',
            'use' => 'sig',
            'key_ops' => [ 'verify' ],
            'alg' => 'RS256',
            'kid' => $this->appConfig->getAppValueString('kid'),
            'n' => $this->appConfig->getAppValueString('public_key_n'),
            'e' => $this->appConfig->getAppValueString('public_key_e'),
        ];

        $jwks = [
            'keys' => [
                $oidcKey,
            ],
        ];

        $decodedStdClass = JWT::decode($result, JWK::parseKeySet($jwks));
        $decodedJwt = (array) $decodedStdClass;

        // Test if decoded JWT contains necessary values
        $this->assertEquals($protocol . "://" . $issuer, $decodedJwt['iss']);
        $this->assertEquals($user_id, $decodedJwt['sub']);
        $this->assertEquals($client->getClientIdentifier(), $decodedJwt['aud']);
        $this->assertEquals($user_id, $decodedJwt['preferred_username']);
        $this->assertArrayNotHasKey('scope', $decodedJwt);
        $this->assertEquals($client->getClientIdentifier(), $decodedJwt['azp']);
        $this->assertEquals('Test User', $decodedJwt['name']);
        $this->assertArrayNotHasKey('website', $decodedJwt);
        $this->assertArrayNotHasKey('middle_name', $decodedJwt);
        $this->assertArrayHasKey('email', $decodedJwt);
        $this->assertEquals('testuser@example.com', $decodedJwt['email']);
        $this->assertArrayHasKey('nonce', $decodedJwt);
        $this->assertEquals('12345678', $decodedJwt['nonce']);
        if ($sid === null) {
            $this->assertArrayNotHasKey('sid', $decodedJwt);
        } else {
            $this->assertSame($sid, $decodedJwt['sid']);
        }
        $reissued = $this->generator->generateIdToken($accessToken, $client, $protocol, $issuer, false);
        $reissuedClaims = (array)JWT::decode($reissued, JWK::parseKeySet($jwks));
        $this->assertNotSame($decodedJwt['jti'], $reissuedClaims['jti']);
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{32}$/', $decodedJwt['jti']);

        // A queued job can have a different host from the issuer at login.
        $logout = $this->generator->generateLogoutTokenForIssuer($client, null, 'session-id-123', 'https://canonical.example.test/cloud');
        $logoutClaims = (array)JWT::decode($logout, JWK::parseKeySet($jwks));
        $this->assertSame('https://canonical.example.test/cloud', $logoutClaims['iss']);
        $this->assertSame($client->getClientIdentifier(), $logoutClaims['aud']);
        $this->assertSame('session-id-123', $logoutClaims['sid']);
        $this->assertArrayNotHasKey('sub', $logoutClaims);
        $this->assertArrayNotHasKey('nonce', $logoutClaims);
        $this->assertObjectHasProperty('http://schemas.openid.net/event/backchannel-logout', $logoutClaims['events']);
    }

    public function testGenerateImplicitIdTokenOmitsUnrequestedExtraClaims() {
        $signingConfig = $this->configureRs256Signing();

        $mockUser = $this->createMock(IUser::class);
        $mockUser->method('getQuota')->willReturn('none');
        $this->userManager
            ->method('get')
            ->willReturn($mockUser);

        $this->groupManager
            ->method('getUserGroups')
            ->willReturn([]);

        $mockAccount = $this->createMock(IAccount::class);
        $this->accountManager
            ->method('getAccount')
            ->willReturn($mockAccount);

        $user_id = '34';

        $client = new Client('TEST', 'http://redirect.uri/callback', 'RS256', 'confidential', 'id_token', 'jwt', false);
        $client->setClientIdentifier('TESTCLIENTIDENTIFIER');
        $client->setId(1);

        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId($user_id);
        $accessToken->setScope('openid');
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $accessToken->setRefreshed($this->time->getTime());
        $accessToken->setNonce('12345678');
        $accessToken->setIdTokenClaims('');

        $result = $this->generator->generateIdToken(
            $accessToken,
            $client,
            'https',
            'issuer.url',
            false,
            true
        );

        $decodedJwt = $this->decodeJwt($result, $signingConfig);

        $this->assertEquals('https://issuer.url', $decodedJwt['iss']);
        $this->assertEquals($user_id, $decodedJwt['sub']);
        $this->assertEquals($client->getClientIdentifier(), $decodedJwt['aud']);
        $this->assertArrayNotHasKey('preferred_username', $decodedJwt);
        $this->assertArrayNotHasKey('scope', $decodedJwt);
        $this->assertArrayNotHasKey('name', $decodedJwt);
        $this->assertEquals('12345678', $decodedJwt['nonce']);
    }

    public function testEssentialNameCannotBypassMissingProfileScope() {
        $signingConfig = $this->configureRs256Signing();

        $mockUser = $this->createMock(IUser::class);
        $mockUser->method('getQuota')->willReturn('none');
        $this->userManager
            ->method('get')
            ->willReturn($mockUser);

        $this->groupManager
            ->method('getUserGroups')
            ->willReturn([]);

        $mockAccount = $this->createMock(IAccount::class);
        $mockAccountProperty = $this->createMock(IAccountProperty::class);
        $mockAccountProperty->method('getValue')->willReturn('');

        $mockDisplayNameProperty = $this->createMock(IAccountProperty::class);
        $mockDisplayNameProperty->method('getValue')->willReturn('Test User');

        $mockAccount
            ->method('getProperty')
            ->willReturnCallback(function($prop) use ($mockDisplayNameProperty, $mockAccountProperty) {
                if ($prop === IAccountManager::PROPERTY_DISPLAYNAME) {
                    return $mockDisplayNameProperty;
                }
                return $mockAccountProperty;
            });
        $this->accountManager
            ->method('getAccount')
            ->willReturn($mockAccount);

        $user_id = '34';

        $client = new Client('TEST', 'http://redirect.uri/callback', 'RS256', 'confidential', 'id_token', 'jwt', false);
        $client->setClientIdentifier('TESTCLIENTIDENTIFIER');
        $client->setId(1);

        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId($user_id);
        $accessToken->setScope('openid');
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $accessToken->setRefreshed($this->time->getTime());
        $accessToken->setNonce('12345678');
        $accessToken->setIdTokenClaims(json_encode([
            'name' => [
                'essential' => true,
            ],
        ]));

        $result = $this->generator->generateIdToken(
            $accessToken,
            $client,
            'https',
            'issuer.url',
            false,
            true
        );

        $decodedJwt = $this->decodeJwt($result, $signingConfig);

        $this->assertArrayNotHasKey('name', $decodedJwt);
        $this->assertArrayNotHasKey('preferred_username', $decodedJwt);
        $this->assertArrayNotHasKey('scope', $decodedJwt);
        $this->assertArrayNotHasKey('updated_at', $decodedJwt);
        $this->assertArrayNotHasKey('picture', $decodedJwt);
    }

    public function testGenerateCodeFlowIdTokenOmitsUnrequestedScopeClaims() {
        $signingConfig = $this->configureRs256Signing();

        $mockUser = $this->createMock(IUser::class);
        $mockUser->method('getQuota')->willReturn('none');
        $this->userManager
            ->method('get')
            ->willReturn($mockUser);

        $this->groupManager
            ->method('getUserGroups')
            ->willReturn([]);

        $mockAccount = $this->createMock(IAccount::class);
        $this->accountManager
            ->method('getAccount')
            ->willReturn($mockAccount);

        $user_id = '34';
        $scope = 'openid profile email roles';

        $client = new Client('TEST', 'http://redirect.uri/callback', 'RS256', 'confidential', 'code', 'jwt', false);
        $client->setClientIdentifier('TESTCLIENTIDENTIFIER');
        $client->setId(1);

        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId($user_id);
        $accessToken->setScope($scope);
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $accessToken->setRefreshed($this->time->getTime());
        $accessToken->setNonce('12345678');
        $accessToken->setIdTokenClaims('');

        $result = $this->generator->generateIdToken(
            $accessToken,
            $client,
            'https',
            'issuer.url',
            false,
            false
        );

        $decodedJwt = $this->decodeJwt($result, $signingConfig);

        $this->assertEquals('https://issuer.url', $decodedJwt['iss']);
        $this->assertEquals($user_id, $decodedJwt['sub']);
        $this->assertEquals($client->getClientIdentifier(), $decodedJwt['aud']);
        $this->assertArrayNotHasKey('preferred_username', $decodedJwt);
        $this->assertArrayNotHasKey('scope', $decodedJwt);
        $this->assertArrayNotHasKey('name', $decodedJwt);
        $this->assertArrayNotHasKey('email', $decodedJwt);
        $this->assertArrayNotHasKey('roles', $decodedJwt);
        $this->assertEquals('12345678', $decodedJwt['nonce']);
    }

    public function testGenerateCodeFlowIdTokenIncludesExplicitlyRequestedClaims() {
        $signingConfig = $this->configureRs256Signing();

        $testEmail = 'testuser@example.com';
        $mockUser = $this->createMock(IUser::class);
        $mockUser->method('getEMailAddress')->willReturn($testEmail);
        $mockUser->method('getQuota')->willReturn('none');
        $this->userManager
            ->method('get')
            ->willReturn($mockUser);

        $this->groupManager
            ->method('getUserGroups')
            ->willReturn([]);

        $mockAccount = $this->createMock(IAccount::class);
        $mockAccountProperty = $this->createMock(IAccountProperty::class);
        $mockAccountProperty->method('getValue')->willReturn('');

        $mockDisplayNameProperty = $this->createMock(IAccountProperty::class);
        $mockDisplayNameProperty->method('getValue')->willReturn('Test User');

        $mockEmailProperty = $this->createMock(IAccountProperty::class);
        $mockEmailProperty->method('getValue')->willReturn($testEmail);

        $mockAccount
            ->method('getProperty')
            ->willReturnCallback(function($prop) use ($mockDisplayNameProperty, $mockEmailProperty, $mockAccountProperty) {
                if ($prop === IAccountManager::PROPERTY_DISPLAYNAME) {
                    return $mockDisplayNameProperty;
                }
                if ($prop === IAccountManager::PROPERTY_EMAIL) {
                    return $mockEmailProperty;
                }
                return $mockAccountProperty;
            });
        $this->accountManager
            ->method('getAccount')
            ->willReturn($mockAccount);

        $user_id = '34';
        $scope = 'openid profile email roles';

        $client = new Client('TEST', 'http://redirect.uri/callback', 'RS256', 'confidential', 'code', 'jwt', false);
        $client->setClientIdentifier('TESTCLIENTIDENTIFIER');
        $client->setId(1);

        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId($user_id);
        $accessToken->setScope($scope);
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $accessToken->setRefreshed($this->time->getTime());
        $accessToken->setNonce('12345678');
        $accessToken->setIdTokenClaims(json_encode([
            'preferred_username' => null,
            'scope' => null,
            'name' => null,
            'email' => [
                'value' => $testEmail,
            ],
            'email_verified' => [
                'values' => [
                    true,
                ],
            ],
        ]));

        $result = $this->generator->generateIdToken(
            $accessToken,
            $client,
            'https',
            'issuer.url',
            false,
            false
        );

        $decodedJwt = $this->decodeJwt($result, $signingConfig);

        $this->assertEquals($user_id, $decodedJwt['preferred_username']);
        $this->assertEquals($scope, $decodedJwt['scope']);
        $this->assertEquals('Test User', $decodedJwt['name']);
        $this->assertEquals($testEmail, $decodedJwt['email']);
        $this->assertTrue($decodedJwt['email_verified']);
        $this->assertArrayNotHasKey('roles', $decodedJwt);
    }

    public function testGenerateHybridIdTokenIncludesCodeHashAndAccessTokenHash() {
        $signingConfig = $this->configureRs256Signing();

        $mockUser = $this->createMock(IUser::class);
        $mockUser->method('getQuota')->willReturn('none');
        $this->userManager
            ->method('get')
            ->willReturn($mockUser);

        $this->groupManager
            ->method('getUserGroups')
            ->willReturn([]);

        $mockAccount = $this->createMock(IAccount::class);
        $this->accountManager
            ->method('getAccount')
            ->willReturn($mockAccount);

        $client = new Client('TEST', 'http://redirect.uri/callback', 'RS256', 'confidential', 'code id_token token', 'jwt', false);
        $client->setClientIdentifier('TESTCLIENTIDENTIFIER');
        $client->setId(1);

        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId('34');
        $accessToken->setScope('openid');
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $accessToken->setRefreshed($this->time->getTime());
        $accessToken->setNonce('12345678');
        $accessToken->setAccessToken('front-channel-access-token');
        $accessToken->setIdTokenClaims('');

        $authorizationCode = 'authorization-code-123';

        $result = $this->generator->generateIdToken(
            $accessToken,
            $client,
            'https',
            'issuer.url',
            true,
            false,
            $authorizationCode
        );

        $decodedJwt = $this->decodeJwt($result, $signingConfig);

        $this->assertEquals($this->expectedIdTokenHash($authorizationCode), $decodedJwt['c_hash']);
        $this->assertEquals($this->expectedIdTokenHash('front-channel-access-token'), $decodedJwt['at_hash']);
    }

    public function testGenerateOpaqueAccessToken() {
        $client = new Client('TEST', 'http://redirect.uri/callback', 'RS256', 'confidential', 'code', 'opaque', false);
        $code = $this->secureRandom->generate(128, ISecureRandom::CHAR_UPPER.ISecureRandom::CHAR_LOWER.ISecureRandom::CHAR_DIGITS);
        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId('34');
        $accessToken->setHashedCode(hash('sha512', $code));
        $accessToken->setScope(substr('openid profile email roles', 0, 128));
        $accessToken->setResource(substr('http://test.rs.url/', 0, 2000));
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $accessToken->setRefreshed($this->time->getTime());
        $accessToken->setNonce('12345678');

        $result = $this->generator->generateAccessToken(
            $accessToken,
            $client,
            'https',
            'https://issuer.url'
        );

        $this->assertEquals(72, strlen($result));
    }

    public function testGenerateJwtAccessToken() {
        // Prepare key material for test
        $config = array(
            "digest_alg" => 'sha512',
            "private_key_bits" => 4096,
            "private_key_type" => OPENSSL_KEYTYPE_RSA
        );
        $keyPair = openssl_pkey_new($config);
        $privateKey = null;
        openssl_pkey_export($keyPair, $privateKey);
        $keyDetails = openssl_pkey_get_details($keyPair);
        $publicKey = $keyDetails['key'];
        $modulus = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($keyDetails['rsa']['n']));
        $exponent = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($keyDetails['rsa']['e']));
        $kid = $this->guidv4();

        // Mock necessary methods
        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(function($key, $default = '') use ($privateKey, $publicKey, $modulus, $exponent, $kid) {
                $map = [
                    'dynamic_client_registration' => 'true',
                    'expire_time' => '3600',
                    'integrate_avatar' => 'id_token',
                    'overwrite_email_verified' => 'true',
                    'private_key' => $privateKey,
                    'public_key' => $publicKey,
                    'public_key_n' => $modulus,
                    'public_key_e' => $exponent,
                    'kid' => $kid,
                ];
                return $map[$key] ?? $default;
            });
        $this->credentialsManager
            ->method('retrieve')
            ->willReturn($privateKey);

        // Create a mock user
        $testEmail = 'testuser@example.com';
        $mockUser = $this->createMock(IUser::class);
        $mockUser->method('getEMailAddress')->willReturn($testEmail);
        $this->userManager
            ->method('get')
            ->willReturn($mockUser);

        $this->groupManager
            ->method('getUserGroups')
            ->willReturn([]);

        // Create mock account and account properties
        $mockAccount = $this->createMock(IAccount::class);
        $mockAccountProperty = $this->createMock(IAccountProperty::class);
        $mockAccountProperty->method('getValue')->willReturn('');

        // Special handling for email property
        $mockEmailProperty = $this->createMock(IAccountProperty::class);
        $mockEmailProperty->method('getValue')->willReturn($testEmail);

        $mockWebsiteProperty = $this->createMock(IAccountProperty::class);
        $mockWebsiteProperty->method('getValue')->willReturn('https://example.test');

        $mockAccount
            ->method('getProperty')
            ->willReturnCallback(function($prop) use ($mockEmailProperty, $mockWebsiteProperty, $mockAccountProperty) {
                if ($prop === IAccountManager::PROPERTY_EMAIL) {
                    return $mockEmailProperty;
                }
                if ($prop === IAccountManager::PROPERTY_WEBSITE) {
                    return $mockWebsiteProperty;
                }
                return $mockAccountProperty;
            });
        $this->accountManager
            ->method('getAccount')
            ->willReturn($mockAccount);

        $user_id = '34';
        $this->userConfig->method('getValueString')
            ->with($user_id, 'oidc', 'restrict_user_information', 'no')
            ->willReturn('website');
        $protocol = 'https';
        $issuer = 'issuer.url';
        $resource = 'http://test.rs.url/';
        $scope = 'openid profile email roles';

        $client = new Client('TEST', 'http://redirect.uri/callback', 'HS256', 'confidential', 'code', 'jwt', false);
        $client->setClientIdentifier('TESTCLIENTIDENTIFIER');
        $client->setSecret('client-secret');
        $client->setId(1);

        $code = $this->secureRandom->generate(128, ISecureRandom::CHAR_UPPER.ISecureRandom::CHAR_LOWER.ISecureRandom::CHAR_DIGITS);
        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId($user_id);
        $accessToken->setHashedCode(hash('sha512', $code));
        $accessToken->setScope(substr($scope, 0, 128));
        $accessToken->setResource(substr($resource, 0, 2000));
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $issuedAt = $this->time->getTime();
        $accessToken->setRefreshed($issuedAt);
        $accessToken->setExpiresAt($issuedAt + 3600);
        $accessToken->setNonce('12345678');

        // Execute test
        $result = $this->generator->generateAccessToken(
            $accessToken,
            $client,
            $protocol,
            $issuer
        );

        // Decode received JWT
        $oidcKey = [
            'kty' => 'RSA',
            'use' => 'sig',
            'key_ops' => [ 'verify' ],
            'alg' => 'RS256',
            'kid' => $this->appConfig->getAppValueString('kid'),
            'n' => $this->appConfig->getAppValueString('public_key_n'),
            'e' => $this->appConfig->getAppValueString('public_key_e'),
        ];

        $jwks = [
            'keys' => [
                $oidcKey,
            ],
        ];

        $decodedStdClass = JWT::decode($result, JWK::parseKeySet($jwks));
        $decodedJwt = (array) $decodedStdClass;

        // Test if decoded JWT contains necessary values
        $this->assertEquals($protocol . "://" . $issuer, $decodedJwt['iss']);
        $this->assertEquals($user_id, $decodedJwt['sub']);
        $this->assertEquals($resource, $decodedJwt['aud']);
        $this->assertEquals($scope, $decodedJwt['scope']);
        $this->assertEquals($client->getClientIdentifier(), $decodedJwt['client_id']);
        $this->assertArrayHasKey('email', $decodedJwt);
        $this->assertEquals('testuser@example.com', $decodedJwt['email']);
        $this->assertArrayNotHasKey('website', $decodedJwt);
        $this->assertArrayHasKey('auth_time', $decodedJwt, 'Existing JWT access-token behavior must remain unchanged by default.');
        $header = json_decode(base64_decode(strtr(explode('.', $result)[0], '-_', '+/')), true);
        $this->assertSame('at+jwt', $header['typ']);
        $this->assertSame('RS256', $header['alg']);
        $this->assertSame($issuedAt, $decodedJwt['iat']);
        $accessToken->setAuthTime(null);
        $unknownTimeJwt = $this->generator->generateAccessToken($accessToken, $client, $protocol, $issuer);
        $this->assertArrayNotHasKey('auth_time', (array)JWT::decode($unknownTimeJwt, JWK::parseKeySet($jwks)));
        $this->assertSame($accessToken->getExpiresAt(), $decodedJwt['exp']);

        // RFC 9068 makes auth_time optional. Token Exchange is not a new End-User
        // authentication event, so exchanged JWTs omit auth_time and use the
        // caller-provided shortened lifetime.
        $accessToken->setExpiresAt($issuedAt + 300);
        $exchangedResult = $this->generator->generateAccessToken(
            $accessToken,
            $client,
            $protocol,
            $issuer,
            300,
            false
        );
        $exchangedDecoded = (array) JWT::decode($exchangedResult, JWK::parseKeySet($jwks));

        $this->assertNotSame($decodedJwt['jti'], $exchangedDecoded['jti']);
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{32}$/', $decodedJwt['jti']);
        $this->assertArrayNotHasKey('auth_time', $exchangedDecoded);
        $this->assertEquals(300, $exchangedDecoded['exp'] - $exchangedDecoded['iat']);
    }

    public function testGenerateJwtAccessTokenException() {
        $this->expectException(JwtCreationErrorException::class);

        // Prepare key material for test
        $config = array(
            "digest_alg" => 'sha512',
            "private_key_bits" => 4096,
            "private_key_type" => OPENSSL_KEYTYPE_RSA
        );
        $keyPair = openssl_pkey_new($config);
        $privateKey = null;
        openssl_pkey_export($keyPair, $privateKey);
        $keyDetails = openssl_pkey_get_details($keyPair);
        $publicKey = $keyDetails['key'];
        $modulus = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($keyDetails['rsa']['n']));
        $exponent = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($keyDetails['rsa']['e']));
        $kid = $this->guidv4();

        // Mock necessary methods
        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(function($key, $default = '') use ($privateKey, $publicKey, $modulus, $exponent, $kid) {
                $map = [
                    'dynamic_client_registration' => 'true',
                    'expire_time' => '3600',
                    'integrate_avatar' => 'id_token',
                    'overwrite_email_verified' => 'true',
                    'private_key' => $privateKey,
                    'public_key' => $publicKey,
                    'public_key_n' => $modulus,
                    'public_key_e' => $exponent,
                    'kid' => $kid,
                ];
                return $map[$key] ?? $default;
            });
        $this->credentialsManager
            ->method('retrieve')
            ->willReturn($privateKey);
        $mockUser = $this->createMock(IUser::class);
        $this->userManager
            ->method('get')
            ->willReturn($mockUser);
        $mockAccount = $this->createMock(IAccount::class);
        $mockAccountProperty = $this->createMock(IAccountProperty::class);
        $mockAccountProperty->method('getValue')->willReturn('');
        $mockAccount
            ->method('getProperty')
            ->willReturn($mockAccountProperty);
        $this->accountManager
            ->method('getAccount')
            ->willReturn($mockAccount);
        $this->groupManager
            ->method('getUserGroups')
            ->willReturnCallback(
                function () {
                    $groupsArr = [];
                    for ($i=0; $i < 65535; $i++) {
                        $groupName = 'group' . $i;
                        $groupObj = new Group($groupName, [], $this->eventDispatcher, $this->userManager, null, $groupName);
                        array_push($groupsArr, $groupObj);
                    }
                    return $groupsArr;
                }
            );

        $user_id = '34';
        $protocol = 'https';
        $issuer = 'issuer.url';
        $resource = 'http://test.rs.url/';
        $scope = 'openid profile email roles';

        $client = new Client('TEST', 'http://redirect.uri/callback', 'RS256', 'confidential', 'code', 'jwt', false);
        $client->setClientIdentifier('TESTCLIENTIDENTIFIER');
        $client->setId(1);

        $code = $this->secureRandom->generate(128, ISecureRandom::CHAR_UPPER.ISecureRandom::CHAR_LOWER.ISecureRandom::CHAR_DIGITS);
        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId($user_id);
        $accessToken->setHashedCode(hash('sha512', $code));
        $accessToken->setScope(substr($scope, 0, 128));
        $accessToken->setResource(substr($resource, 0, 2000));
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($this->time->getTime());
        $accessToken->setRefreshed($this->time->getTime());
        $accessToken->setNonce('12345678');

        // Execute test
        $result = $this->generator->generateAccessToken(
            $accessToken,
            $client,
            $protocol,
            $issuer
        );

        // Decode received JWT
        $oidcKey = [
            'kty' => 'RSA',
            'use' => 'sig',
            'key_ops' => [ 'verify' ],
            'alg' => 'RS256',
            'kid' => $this->appConfig->getAppValueString('kid'),
            'n' => $this->appConfig->getAppValueString('public_key_n'),
            'e' => $this->appConfig->getAppValueString('public_key_e'),
        ];

        $jwks = [
            'keys' => [
                $oidcKey,
            ],
        ];

        JWT::decode($result, JWK::parseKeySet($jwks));
    }

    public function testGenerateBackChannelLogoutTokenUsesRs256RegardlessOfClientAlgorithm(): void
    {
        $jwks = $this->configureRsaSigningKey();
        $client = new Client('Back-channel RP', [], 'HS256', 'confidential');
        $client->setClientIdentifier('backchannel-client');

        $this->urlGenerator->method('getWebroot')->willReturn('/nextcloud');

        $jwt = $this->generator->generateLogoutToken(
            $client,
            'test-user',
            'session-id-123',
            'https',
            'cloud.example.com'
        );

        [$encodedHeader, $encodedPayload] = explode('.', $jwt);
        $header = $this->decodeJwtPart($encodedHeader);
        $payload = $this->decodeJwtPart($encodedPayload);

        $this->assertSame('logout+jwt', $header['typ']);
        $this->assertSame('RS256', $header['alg']);
        $this->assertSame('https://cloud.example.com/nextcloud', $payload['iss']);
        $this->assertSame('test-user', $payload['sub']);
        $this->assertSame('backchannel-client', $payload['aud']);
        $this->assertSame('session-id-123', $payload['sid']);
        $this->assertSame(120, $payload['exp'] - $payload['iat']);
        $this->assertNotEmpty($payload['jti']);
        $this->assertArrayHasKey('http://schemas.openid.net/event/backchannel-logout', $payload['events']);
        $this->assertArrayNotHasKey('nonce', $payload);
        $this->assertSame('test-key-id', $header['kid']);
        $decoded = (array)JWT::decode($jwt, JWK::parseKeySet($jwks));
        $this->assertSame('test-user', $decoded['sub']);
    }

    public function testGenerateBackChannelLogoutTokenWithoutUserUsesSidOnly(): void
    {
        $this->configureRsaSigningKey();
        $client = new Client('Back-channel RP', [], 'HS256', 'confidential');
        $client->setClientIdentifier('backchannel-client');

        $this->urlGenerator->method('getWebroot')->willReturn('/nextcloud');

        $jwt = $this->generator->generateLogoutToken(
            $client,
            null,
            'session-id-123',
            'https',
            'cloud.example.com'
        );

        [, $encodedPayload] = explode('.', $jwt);
        $payload = $this->decodeJwtPart($encodedPayload);

        $this->assertArrayNotHasKey('sub', $payload);
        $this->assertSame('session-id-123', $payload['sid']);
        $this->assertSame('backchannel-client', $payload['aud']);
        $this->assertArrayHasKey('http://schemas.openid.net/event/backchannel-logout', $payload['events']);
    }

    public function testBackChannelLogoutTokenIgnoresClientSigningAlgorithm(): void
    {
        $jwks = $this->configureRsaSigningKey();
        $client = new Client('Back-channel RP', [], 'RS256', 'confidential');
        $client->setClientIdentifier('backchannel-client');
        // Client::__construct() historically normalizes non-RS256 values to HS256.
        // Simulate an invalid value loaded from persisted state explicitly. Logout
        // Token signing does not use this ID-token-specific setting.
        $client->setSigningAlg('ES256');
        $this->urlGenerator->method('getWebroot')->willReturn('/nextcloud');

        $jwt = $this->generator->generateLogoutToken(
            $client,
            'test-user',
            'session-id-123',
            'https',
            'cloud.example.com'
        );

        $header = $this->decodeJwtPart(explode('.', $jwt)[0]);
        $this->assertSame('RS256', $header['alg']);
        $decoded = (array)JWT::decode($jwt, JWK::parseKeySet($jwks));
        $this->assertSame('test-user', $decoded['sub']);
    }

    private function configureRsaSigningKey(): array
    {
        $keyPair = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $privateKey = '';
        openssl_pkey_export($keyPair, $privateKey);
        $keyDetails = openssl_pkey_get_details($keyPair);

        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(static fn ($key, $default = ''): string => $key === 'kid' ? 'test-key-id' : $default);
        $this->credentialsManager
            ->method('retrieve')
            ->willReturn($privateKey);

        return [
            'keys' => [[
                'kty' => 'RSA',
                'use' => 'sig',
                'key_ops' => ['verify'],
                'alg' => 'RS256',
                'kid' => 'test-key-id',
                'n' => JWT::urlsafeB64Encode($keyDetails['rsa']['n']),
                'e' => JWT::urlsafeB64Encode($keyDetails['rsa']['e']),
            ]],
        ];
    }

    private function decodeJwtPart(string $part): array
    {
        $value = strtr($part, '-_', '+/');
        $padding = strlen($value) % 4;
        if ($padding !== 0) {
            $value .= str_repeat('=', 4 - $padding);
        }

        return json_decode((string)base64_decode($value, true), true, 512, JSON_THROW_ON_ERROR);
    }

    private function configureRs256Signing(): array
    {
        $config = array(
            "digest_alg" => 'sha512',
            "private_key_bits" => 4096,
            "private_key_type" => OPENSSL_KEYTYPE_RSA
        );
        $keyPair = openssl_pkey_new($config);
        $privateKey = null;
        openssl_pkey_export($keyPair, $privateKey);
        $keyDetails = openssl_pkey_get_details($keyPair);
        $publicKey = $keyDetails['key'];
        $modulus = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($keyDetails['rsa']['n']));
        $exponent = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($keyDetails['rsa']['e']));
        $kid = $this->guidv4();

        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(function($key, $default = '') use ($privateKey, $publicKey, $modulus, $exponent, $kid) {
                $map = [
                    'dynamic_client_registration' => 'true',
                    'expire_time' => '3600',
                    'integrate_avatar' => 'id_token',
                    'overwrite_email_verified' => 'true',
                    'private_key' => $privateKey,
                    'public_key' => $publicKey,
                    'public_key_n' => $modulus,
                    'public_key_e' => $exponent,
                    'kid' => $kid,
                ];
                return $map[$key] ?? $default;
            });
        $this->credentialsManager
            ->method('retrieve')
            ->willReturn($privateKey);

        return [
            'kid' => $kid,
            'modulus' => $modulus,
            'exponent' => $exponent,
        ];
    }

    private function decodeJwt(string $jwt, array $signingConfig): array
    {
        $oidcKey = [
            'kty' => 'RSA',
            'use' => 'sig',
            'key_ops' => [ 'verify' ],
            'alg' => 'RS256',
            'kid' => $signingConfig['kid'],
            'n' => $signingConfig['modulus'],
            'e' => $signingConfig['exponent'],
        ];

        $decodedStdClass = JWT::decode($jwt, JWK::parseKeySet([
            'keys' => [
                $oidcKey,
            ],
        ]));

        return (array) $decodedStdClass;
    }

    private function expectedIdTokenHash(string $value): string
    {
        $hash = hash('sha256', $value, true);
        return rtrim(strtr(base64_encode(substr($hash, 0, intdiv(strlen($hash), 2))), '+/', '-_'), '=');
    }

    private function guidv4($data = null)
    {
        // Generate 16 bytes (128 bits) of random data or use the data passed into the function.
        $data = $data ?? random_bytes(16);
        assert(strlen($data) == 16);

        // Set version to 0100
        $data[6] = chr(ord($data[6]) & 0x0f | 0x40);
        // Set bits 6-7 to 10
        $data[8] = chr(ord($data[8]) & 0x3f | 0x80);

        // Output the 36 character UUID.
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }
}
