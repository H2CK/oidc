<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2025 Thorsten Jagel <dev@jagel.net>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\OIDCIdentityProvider\Tests\Integration\Listener;

use OCA\OIDCIdentityProvider\AppInfo\Application;
use OCA\OIDCIdentityProvider\Db\AccessToken;
use OCA\OIDCIdentityProvider\Db\AccessTokenMapper;
use OCA\OIDCIdentityProvider\Db\RefreshTokenMapper;
use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\Group;
use OCA\OIDCIdentityProvider\Db\GroupMapper;
use OCA\OIDCIdentityProvider\Db\GroupScopeMapper;
use OCA\OIDCIdentityProvider\Event\TokenGenerationRequestEvent;
use OCA\OIDCIdentityProvider\Exceptions\ClientNotFoundException;
use OCA\OIDCIdentityProvider\Listener\TokenGenerationRequestListener;
use OCA\OIDCIdentityProvider\Service\ScopeCeilingService;
use OCA\OIDCIdentityProvider\Util\JwtGenerator;
use OCP\AppFramework\Services\IAppConfig;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IGroupManager;
use OCP\IURLGenerator;
use OCP\Security\ISecureRandom;
use OCP\IUserManager;
use OCP\Server;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;

/**
 * Integration test for TokenGenerationRequestListener.
 * Tests both positive and negative scenarios for token generation.
 */
#[\PHPUnit\Framework\Attributes\Group(name: 'DB')]
class TokenGenerationRequestListenerTest extends \Test\TestCase
{

    private ClientMapper $clientMapper;
    private AccessTokenMapper $accessTokenMapper;
    private $userManager;
    private ITimeFactory $time;
    private ISecureRandom $secureRandom;
    private IURLGenerator $urlGenerator;
    private IAppConfig $appConfig;
    private LoggerInterface $logger;
    private JwtGenerator $jwtGenerator;

    private TokenGenerationRequestListener $listener;

    private GroupMapper $groupMapper;
    private GroupScopeMapper $groupScopeMapper;
    private IGroupManager $groupManager;

    private string $testUserId = 'test-oidc-user';
    private string $testGroupA = 'test-oidc-scope-group-a';
    private string $testGroupB = 'test-oidc-scope-group-b';
    private string $testClientId = 'test-client-id';
    private string $testClientSecret = 'test-secret';

    protected function setUp(): void
    {
        parent::setUp();

        // Get real services from the container
        $this->clientMapper = Server::get(ClientMapper::class);
        $this->accessTokenMapper = Server::get(AccessTokenMapper::class);
        $this->userManager = Server::get(IUserManager::class);
        $this->time = Server::get(ITimeFactory::class);
        $this->secureRandom = Server::get(ISecureRandom::class);
        $this->urlGenerator = Server::get(IURLGenerator::class);
        $this->logger = Server::get(LoggerInterface::class);
        $this->appConfig = $this->createMock(IAppConfig::class);
        $this->groupMapper = Server::get(GroupMapper::class);
        $this->groupScopeMapper = Server::get(GroupScopeMapper::class);
        $this->groupManager = Server::get(IGroupManager::class);

        // Create JwtGenerator with real dependencies
        $app = new \OCP\AppFramework\App('oidc');
        $appContainer = $app->getContainer();
        $this->jwtGenerator = $appContainer->get(JwtGenerator::class);

        $this->listener = $this->createListener($this->logger);

        // Clean up any existing test data
        $this->cleanupTestData();
        $this->setupTestData();
    }

    protected function tearDown(): void
    {
        $this->cleanupTestData();
        parent::tearDown();
    }

    private function cleanupTestData(): void
    {
        foreach ([$this->testGroupA, $this->testGroupB] as $gid) {
            $this->groupScopeMapper->deleteByGroupId($gid);
            $this->groupManager->get($gid)?->delete();
        }

        try {
            // Delete the test client (this will cascade and delete related access tokens)
            $client = $this->clientMapper->getByIdentifier($this->testClientId);
            if ($client !== null) {
                $this->clientMapper->delete($client);
            }
        } catch (\Exception $e) {
            // Ignore errors during cleanup
        }

        try {
            // Delete test user
            if ($this->userManager->userExists($this->testUserId)) {
                $user = $this->userManager->get($this->testUserId);
                $user->delete();
            }
        } catch (\Exception $e) {
            // Ignore errors during cleanup
        }
    }

    private function setupTestData(): void
    {
        // Create test user if it doesn't exist
        if (!$this->userManager->userExists($this->testUserId)) {
            $this->userManager->createUser($this->testUserId, 'test-password');
        }

        // Create test client if it doesn't exist
        try {
            $existingClient = $this->clientMapper->getByIdentifier($this->testClientId);
            if ($existingClient === null) {
                $client = new Client(
                    'Test Client',
                    ['https://client.example.com/callback'],
                    'RS256',
                    'confidential',
                    'code',
                    'opaque',
                    'openid profile email',
                    '',
                    false
                );
                $client->setClientIdentifier($this->testClientId);
                $client->setSecret($this->testClientSecret);
                $this->clientMapper->insert($client);
            }
        } catch (ClientNotFoundException) {
            $client = new Client(
                'Test Client',
                ['https://client.example.com/callback'],
                'RS256',
                'confidential',
                'code',
                'opaque',
                'openid profile email',
                '',
                false
            );
            $client->setClientIdentifier($this->testClientId);
            $client->setSecret($this->testClientSecret);
            $this->clientMapper->insert($client);
        }
    }

    /**
     * Test token generation with valid client and user (positive scenario)
     */
    public function testTokenGenerationWithValidClientAndUser(): void
    {
        // Setup app config mock
        $this->appConfig->method('getAppValueString')
            ->willReturnCallback(function ($key, $default) {
                $config = [
                    Application::APP_CONFIG_DEFAULT_EXPIRE_TIME => Application::DEFAULT_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME => Application::DEFAULT_REFRESH_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME => Application::DEFAULT_CLIENT_EXPIRE_TIME,
                    'kid' => 'test-kid',
                    'public_key_n' => 'test-n',
                    'public_key_e' => 'test-e',
                ];
                return $config[$key] ?? $default;
            });

        // Create event
        $event = new TokenGenerationRequestEvent(
            $this->testClientId,
            $this->testUserId,
            '',
            '',
            $this->testClientId
        );

        // Handle the event
        $this->listener->handle($event);

        // Verify that tokens were generated
        $this->assertNotNull($event->getAccessToken(), 'Access token should be generated');
        $this->assertNotNull($event->getIdToken(), 'ID token should be generated');
        $this->assertNotNull($event->getRefreshToken(), 'Refresh token should be generated');
        $this->assertNotNull($event->getExpiresIn(), 'Expires in should be set');
        $this->assertEquals(Application::DEFAULT_EXPIRE_TIME, $event->getExpiresIn(), 'Expires in should match default');
        $this->assertSame($this->testClientId, $event->getClientIdentifier());
        $this->assertSame('openid', $event->getScope());
        $this->assertSame($this->testClientId, $event->getAudience());
        $this->assertNull($event->getResource());

        // Verify the access token was stored in the database by trying to retrieve it
        try {
            $storedToken = $this->accessTokenMapper->getByAccessToken($event->getAccessToken());
            $this->assertNotNull($storedToken, 'Access token should be stored in database');
            $this->assertEquals($this->testUserId, $storedToken->getUserId(), 'Stored token should have correct user ID');
            $this->assertGreaterThan(0, $storedToken->getRefreshed(), 'Refreshed must be an issuance timestamp');
            $this->assertEquals(
                (int)Application::DEFAULT_EXPIRE_TIME,
                $storedToken->getExpiresAt() - $storedToken->getRefreshed(),
                'Absolute access-token expiry must match the configured lifetime'
            );
            $this->assertLessThanOrEqual($this->time->getTime(), $storedToken->getRefreshed());
        } catch (\Exception $e) {
            $this->fail('Failed to retrieve stored access token: ' . $e->getMessage());
        }
    }

    /**
     * Test token generation with extra scopes (positive scenario)
     */
    public function testTokenGenerationWithExtraScopes(): void
    {
        // Setup app config mock
        $this->appConfig->method('getAppValueString')
            ->willReturnCallback(function ($key, $default) {
                $config = [
                    Application::APP_CONFIG_DEFAULT_EXPIRE_TIME => Application::DEFAULT_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME => Application::DEFAULT_REFRESH_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME => Application::DEFAULT_CLIENT_EXPIRE_TIME,
                    'kid' => 'test-kid',
                    'public_key_n' => 'test-n',
                    'public_key_e' => 'test-e',
                ];
                return $config[$key] ?? $default;
            });

        $extraScopes = 'custom:scope:read custom:scope:write';
        $this->setClientAllowedScopes('openid profile email ' . $extraScopes);

        // Create event with extra scopes
        $event = new TokenGenerationRequestEvent(
            $this->testClientId,
            $this->testUserId,
            $extraScopes,
            '',
            $this->testClientId
        );

        // Handle the event
        $this->listener->handle($event);

        // Verify that tokens were generated
        $this->assertNotNull($event->getAccessToken(), 'Access token should be generated');
        $this->assertNotNull($event->getIdToken(), 'ID token should be generated');

        // Only openid is implicit; profile and email must be explicitly requested.
        try {
            $storedToken = $this->accessTokenMapper->getByAccessToken($event->getAccessToken());
            $scope = $storedToken->getScope();

            $this->assertSame('openid custom:scope:read custom:scope:write', $scope);
            $this->assertSame($scope, $event->getScope());
        } catch (\Exception $e) {
            $this->fail('Failed to retrieve stored access token: ' . $e->getMessage());
        }
    }

    /**
     * Test token generation with resource (positive scenario)
     */
    public function testTokenGenerationWithResource(): void
    {
        // Setup app config mock
        $this->appConfig->method('getAppValueString')
            ->willReturnCallback(function ($key, $default) {
                $config = [
                    Application::APP_CONFIG_DEFAULT_EXPIRE_TIME => Application::DEFAULT_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME => Application::DEFAULT_REFRESH_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME => Application::DEFAULT_CLIENT_EXPIRE_TIME,
                    'kid' => 'test-kid',
                    'public_key_n' => 'test-n',
                    'public_key_e' => 'test-e',
                ];
                return $config[$key] ?? $default;
            });

        $resource = 'https://api.example.com/resource';

        // Create event with resource
        $event = new TokenGenerationRequestEvent(
            $this->testClientId,
            $this->testUserId,
            '',
            $resource,
            $resource
        );

        // Handle the event
        $this->listener->handle($event);

        // Verify that tokens were generated
        $this->assertNotNull($event->getAccessToken(), 'Access token should be generated');
        $this->assertNotNull($event->getIdToken(), 'ID token should be generated');
        $this->assertSame($resource, $event->getAudience());
        $this->assertSame($resource, $event->getResource());

        // Verify the resource in the stored access token
        try {
            $storedToken = $this->accessTokenMapper->getByAccessToken($event->getAccessToken());
            $this->assertEquals($resource, $storedToken->getResource(), 'Resource should be set correctly');
        } catch (\Exception $e) {
            $this->fail('Failed to retrieve stored access token: ' . $e->getMessage());
        }
    }

    public function testExpectedAudienceMismatchDoesNotMintTokens(): void
    {
        $this->configureAppConfig();
        $event = new TokenGenerationRequestEvent(
            $this->testClientId,
            $this->testUserId,
            '',
            '',
            'https://unexpected.example/resource'
        );

        $this->listener->handle($event);

        $this->assertNull($event->getAccessToken());
        $this->assertNull($event->getAudience());
        $this->assertNull($event->getScope());
    }

    public function testLegacyConstructorRemainsUsableAndLogsDeprecation(): void
    {
        $this->configureAppConfig();
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with(
                $this->stringContains('deprecated'),
                ['event' => TokenGenerationRequestEvent::class]
            );
        $listener = $this->createListener($logger);
        $event = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId);

        $listener->handle($event);

        $this->assertNotNull($event->getAccessToken());
        $this->assertSame($this->testClientId, $event->getClientIdentifier());
    }

    public function testLegacyConstructorIsRejectedStartingWithVersion27(): void
    {
        $this->configureAppConfig('2.7.0');
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with(
                'Rejected legacy TokenGenerationRequestEvent without an expected-audience argument.',
                ['app_version' => '2.7.0']
            );
        $listener = $this->createListener($logger);
        $legacyEvent = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId);

        $listener->handle($legacyEvent);

        $this->assertNull($legacyEvent->getAccessToken());
        $this->assertNull($legacyEvent->getScope());

        $explicitNullEvent = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId, '', '', null);
        $listener->handle($explicitNullEvent);

        $this->assertNotNull($explicitNullEvent->getAccessToken());
    }

    /**
     * Test token generation with non-existent client (negative scenario)
     */
    public function testTokenGenerationWithNonExistentClient(): void
    {
        // Setup app config mock (won't be used as client won't be found)
        $this->appConfig->method('getAppValueString')
            ->willReturnCallback(function ($key, $default) {
                $config = [
                    Application::APP_CONFIG_DEFAULT_EXPIRE_TIME => Application::DEFAULT_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME => Application::DEFAULT_REFRESH_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME => Application::DEFAULT_CLIENT_EXPIRE_TIME,
                    'kid' => 'test-kid',
                    'public_key_n' => 'test-n',
                    'public_key_e' => 'test-e',
                ];
                return $config[$key] ?? $default;
            });

        $nonExistentClientId = 'non-existent-client';

        // Create event with non-existent client
        $event = new TokenGenerationRequestEvent(
            $nonExistentClientId,
            $this->testUserId,
            '',
            '',
            $nonExistentClientId
        );

        // Handle the event
        $this->listener->handle($event);

        // Verify that tokens were NOT generated
        $this->assertNull($event->getAccessToken(), 'Access token should not be generated for non-existent client');
        $this->assertNull($event->getIdToken(), 'ID token should not be generated for non-existent client');
        $this->assertNull($event->getRefreshToken(), 'Refresh token should not be generated for non-existent client');
    }

    /**
     * Test token generation with expired client (negative scenario)
     */
    public function testTokenGenerationWithExpiredClient(): void
    {
        // Setup app config mock
        $this->appConfig->method('getAppValueString')
            ->willReturnCallback(function ($key, $default) {
                $config = [
                    Application::APP_CONFIG_DEFAULT_EXPIRE_TIME => Application::DEFAULT_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME => Application::DEFAULT_REFRESH_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME => Application::DEFAULT_CLIENT_EXPIRE_TIME,
                    'kid' => 'test-kid',
                    'public_key_n' => 'test-n',
                    'public_key_e' => 'test-e',
                ];
                return $config[$key] ?? $default;
            });

        // Clean up any existing expired client from previous runs
        $expiredClientId = 'expired-client-id-' . uniqid();
        $client = new Client(
            'Expired Client',
            ['https://client.example.com/callback'],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid profile email',
            '',
            true  // DCR client
        );
        $client->setClientIdentifier($expiredClientId);
        $client->setSecret('expired-secret');
        $client->setIssuedAt($this->time->getTime() - 7200); // Issued 2 hours ago
        $this->clientMapper->insert($client);

        // Create event with expired client
        $event = new TokenGenerationRequestEvent(
            $expiredClientId,
            $this->testUserId,
            '',
            '',
            $expiredClientId
        );

        // Handle the event
        $this->listener->handle($event);

        // Verify that tokens were NOT generated
        $this->assertNull($event->getAccessToken(), 'Access token should not be generated for expired client');
        $this->assertNull($event->getIdToken(), 'ID token should not be generated for expired client');
        $this->assertNull($event->getRefreshToken(), 'Refresh token should not be generated for expired client');

        // Cleanup
        try {
            $expiredClient = $this->clientMapper->getByIdentifier($expiredClientId);
            if ($expiredClient !== null) {
                $this->clientMapper->delete($expiredClient);
            }
        } catch (\Exception $e) {
            // Ignore cleanup errors
        }
    }

    /**
     * Test that listener ignores non-TokenGenerationRequestEvent events (negative scenario)
     */
    public function testListenerIgnoresOtherEvents(): void
    {
        // Create a mock event that is not a TokenGenerationRequestEvent
        $mockEvent = $this->createMock(\OCP\EventDispatcher\Event::class);

        // Handle the event - should do nothing
        $this->listener->handle($mockEvent);

        // No assertions needed - the method should just return without errors
        $this->assertTrue(true, 'Listener should ignore non-TokenGenerationRequestEvent events');
    }

    /**
     * Test token generation with refresh token expiration set to 'never' (positive scenario)
     */
    public function testTokenGenerationWithRefreshTokenNeverExpires(): void
    {
        // Setup app config mock
        $this->appConfig->method('getAppValueString')
            ->willReturnCallback(function ($key, $default) {
                $config = [
                    Application::APP_CONFIG_DEFAULT_EXPIRE_TIME => Application::DEFAULT_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME => 'never',
                    Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME => Application::DEFAULT_CLIENT_EXPIRE_TIME,
                    'kid' => 'test-kid',
                    'public_key_n' => 'test-n',
                    'public_key_e' => 'test-e',
                ];
                return $config[$key] ?? $default;
            });

        // Create event
        $event = new TokenGenerationRequestEvent(
            $this->testClientId,
            $this->testUserId,
            '',
            '',
            $this->testClientId
        );

        // Handle the event
        $this->listener->handle($event);

        // Verify that tokens were generated
        $this->assertNotNull($event->getAccessToken(), 'Access token should be generated');
        $this->assertNotNull($event->getIdToken(), 'ID token should be generated');
        $this->assertNotNull($event->getRefreshToken(), 'Refresh token should be generated');
        $this->assertNull($event->getRefreshExpiresIn(), 'Refresh expires in should be null when set to never');

        // Cleanup the generated token
        try {
            $storedToken = $this->accessTokenMapper->getByAccessToken($event->getAccessToken());
            $this->accessTokenMapper->delete($storedToken);
        } catch (\Exception $e) {
            // Ignore cleanup errors
        }
    }

    private function configureAppConfig(string $installedVersion = '2.6.3'): void
    {
        $this->appConfig->method('getAppValueString')
            ->willReturnCallback(function ($key, $default) use ($installedVersion) {
                $config = [
                    Application::APP_CONFIG_DEFAULT_EXPIRE_TIME => Application::DEFAULT_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME => Application::DEFAULT_REFRESH_EXPIRE_TIME,
                    Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME => Application::DEFAULT_CLIENT_EXPIRE_TIME,
                    'kid' => 'test-kid',
                    'public_key_n' => 'test-n',
                    'public_key_e' => 'test-e',
                    'installed_version' => $installedVersion,
                ];
                return $config[$key] ?? $default;
            });
    }

    private function createListener(LoggerInterface $logger): TokenGenerationRequestListener
    {
        return new TokenGenerationRequestListener(
            $logger,
            $this->secureRandom,
            $this->time,
            $this->appConfig,
            $this->accessTokenMapper,
            $this->jwtGenerator,
            $this->clientMapper,
            $this->urlGenerator,
            $this->groupMapper,
            $this->groupManager,
            $this->userManager,
            Server::get(ScopeCeilingService::class),
            Server::get(RefreshTokenMapper::class)
        );
    }

    private function setClientAllowedScopes(string $allowedScopes): void
    {
        $client = $this->clientMapper->getByIdentifier($this->testClientId);
        $client->setAllowedScopes($allowedScopes);
        $this->clientMapper->update($client);
    }

    private function addTestUserToGroup(string $gid, ?string $ceiling): void
    {
        $group = $this->groupManager->get($gid) ?? $this->groupManager->createGroup($gid);
        $group->addUser($this->userManager->get($this->testUserId));
        if ($ceiling !== null) {
            $this->groupScopeMapper->upsert($gid, $ceiling);
        }
    }

    private function mintScope(string $extraScopes): ?string
    {
        $event = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId, $extraScopes, '', $this->testClientId);
        $this->listener->handle($event);
        if ($event->getAccessToken() === null) {
            return null;
        }
        return $this->accessTokenMapper->getByAccessToken($event->getAccessToken())->getScope();
    }

    /**
     * Extra scopes outside the client's allowed_scopes are dropped, as on the
     * authorize endpoint.
     */
    public function testExtraScopesOutsideClientAllowedScopesAreDropped(): void
    {
        $this->configureAppConfig();
        $this->setClientAllowedScopes('openid profile email notes.read');

        $scope = $this->mintScope('notes.read notes.write');

        $this->assertSame('openid notes.read', $scope);
    }

    /**
     * The per-group ceiling clamps event-minted tokens (Astrolabe's path).
     */
    public function testGroupScopeCeilingClampsExtraScopes(): void
    {
        $this->configureAppConfig();
        $this->setClientAllowedScopes('');
        $this->addTestUserToGroup($this->testGroupA, 'notes.read');

        $scope = $this->mintScope('notes.read notes.write files.read');

        $this->assertSame('openid notes.read', $scope);
    }

    public function testGroupScopeCeilingIsUnionOfGroups(): void
    {
        $this->configureAppConfig();
        $this->setClientAllowedScopes('');
        $this->addTestUserToGroup($this->testGroupA, 'notes.read');
        $this->addTestUserToGroup($this->testGroupB, 'files.read');

        $scope = $this->mintScope('notes.read notes.write files.read');

        $this->assertSame('openid notes.read files.read', $scope);
    }

    public function testUserInNoConfiguredGroupIsUnrestricted(): void
    {
        $this->configureAppConfig();
        $this->setClientAllowedScopes('');
        $this->addTestUserToGroup($this->testGroupA, null);

        $scope = $this->mintScope('notes.read notes.write');

        $this->assertSame('openid notes.read notes.write', $scope);
    }

    /**
     * The client group gate applies to event minting too: no token for a user
     * outside the client's groups.
     */
    public function testClientGroupGateDeniesUserOutsideClientGroups(): void
    {
        $this->configureAppConfig();
        if ($this->groupManager->get($this->testGroupB) === null) {
            $this->groupManager->createGroup($this->testGroupB);
        }
        $client = $this->clientMapper->getByIdentifier($this->testClientId);
        $mapping = new Group();
        $mapping->setClientId($client->getId());
        $mapping->setGroupId($this->testGroupB);
        $this->groupMapper->insert($mapping);

        try {
            $this->assertNull($this->mintScope(''), 'No token for a user outside the client groups');

            $this->addTestUserToGroup($this->testGroupB, null);
            $this->assertNotNull($this->mintScope(''), 'Token once the user joins a client group');
        } finally {
            $this->groupMapper->deleteByClientId($client->getId());
        }
    }

    public function testEmptyScopeCeilingDoesNotRestoreDefaultPermissions(): void {
        $this->configureAppConfig();
        $this->setClientAllowedScopes('notes.read');
        $event = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId, '', '', $this->testClientId);

        $this->listener->handle($event);

        $this->assertNull($event->getAccessToken());
        $this->assertNull($event->getIdToken());
        $this->assertNull($event->getRefreshToken());
    }

    public function testOAuthOnlyEventDoesNotReceiveAnIdToken(): void {
        $this->configureAppConfig();
        $this->setClientAllowedScopes('profile');
        $event = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId, 'profile', '', $this->testClientId);

        $this->listener->handle($event);

        $this->assertNotNull($event->getAccessToken());
        $this->assertSame('profile', $this->accessTokenMapper->getByAccessToken($event->getAccessToken())->getScope());
        $this->assertNull($event->getIdToken());
    }

    public function testEventRespectsRegisteredRefreshGrant(): void {
        $this->configureAppConfig();
        $client = $this->clientMapper->getByIdentifier($this->testClientId);
        $client->setRegisteredGrantTypes(['authorization_code']);
        $this->clientMapper->update($client);
        $event = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId, '', '', $this->testClientId);

        $this->listener->handle($event);

        $this->assertNotNull($event->getAccessToken());
        $this->assertNotNull($event->getIdToken());
        $this->assertNull($event->getRefreshToken());
        $this->assertNull($event->getRefreshExpiresIn());
    }

    public function testInvalidOrOversizedEventScopeDoesNotMintTokens(): void {
        $this->configureAppConfig();
        foreach (["notes.read\nnotes.write", str_repeat('a', Application::MAX_SCOPE_LENGTH)] as $extraScopes) {
            $event = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId, $extraScopes, '', $this->testClientId);
            $this->listener->handle($event);
            $this->assertNull($event->getAccessToken());
            $this->assertNull($event->getIdToken());
            $this->assertNull($event->getRefreshToken());
        }
    }

    public function testEventRefreshTokenCanBeRedeemedAndRotatedTwice(): void {
        $this->configureAppConfig();
        $this->setClientAllowedScopes('openid profile Files:Read');
        $event = new TokenGenerationRequestEvent($this->testClientId, $this->testUserId, 'Files:Read', '', $this->testClientId);
        $this->listener->handle($event);
        $presented = $event->getRefreshToken();
        $this->assertNotNull($presented);
        $refreshMapper = Server::get(RefreshTokenMapper::class);
        $firstRecord = $refreshMapper->findByToken($presented);
        $this->assertNotNull($firstRecord);
        $this->assertTrue($this->accessTokenMapper->getById($firstRecord->getAccessTokenId())->getEventGenerated());

        $controller = (new \OCP\AppFramework\App('oidc'))->getContainer()->get(\OCA\OIDCIdentityProvider\Controller\OIDCApiController::class);
        $request = $this->createMock(\OCP\IRequest::class);
        $request->method('getHeader')->willReturnCallback(static fn (string $name): string => $name === 'Content-Type' ? 'application/x-www-form-urlencoded' : '');
        $instanceUrl = $this->urlGenerator->getAbsoluteURL('/');
        $request->method('getServerProtocol')->willReturn(parse_url($instanceUrl, PHP_URL_SCHEME));
        $host = parse_url($instanceUrl, PHP_URL_HOST);
        $port = parse_url($instanceUrl, PHP_URL_PORT);
        if ($port !== null) { $host .= ':' . $port; }
        $request->method('getServerHost')->willReturn($host);
        $requestProperty = new \ReflectionProperty(\OCP\AppFramework\Controller::class, 'request');
        $requestProperty->setValue($controller, $request);
        $parser = $this->createMock(\OCA\OIDCIdentityProvider\Util\FormUrlencodedParameterParser::class);
        $parser->method('readSelectedParameters')->willReturnCallback(function (array $names) use (&$presented): array {
            $values = ['grant_type' => 'refresh_token', 'refresh_token' => $presented,
                'client_id' => $this->testClientId, 'client_secret' => $this->testClientSecret];
            $result = [];
            foreach ($names as $name) { $result[$name] = isset($values[$name]) ? [$values[$name]] : []; }
            return $result;
        });
        (new \ReflectionProperty($controller, 'formUrlencodedParameterParser'))->setValue($controller, $parser);
        for ($i = 0; $i < 2; $i++) {
            $old = $presented;
            $response = $controller->getToken();
            $this->assertSame(200, $response->getStatus());
            $this->assertStringContainsString('Files:Read', $response->getData()['scope']);
            $presented = $response->getData()['refresh_token'];
            $this->assertNotSame($old, $presented);
            $this->assertGreaterThan(0, $refreshMapper->findByToken($old)->getUsedAt());
            $this->assertSame(0, $refreshMapper->findByToken($presented)->getUsedAt());
        }
    }
}
