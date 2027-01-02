<?php

namespace OCA\OIDCIdentityProvider\Tests\Unit\Controller;

use PHPUnit\Framework\TestCase;

use OCP\IRequest;
use OCP\IL10N;
use OCP\L10N\IFactory AS L10nFactory;
use OCP\IGroupManager;
use OCP\Group\ISubAdmin;
use OCP\IDBConnection;
use OCP\IURLGenerator;
use OCP\ISession;
use OCP\IUserSession;
use OCP\IUserManager;
use OCP\Server;
use OCP\Config\IUserConfig;
use OCP\IConfig;
use OCP\Accounts\IAccountManager;
use OCP\AppFramework\Services\IAppConfig;
use OCP\AppFramework\Utility\ITimeFactory;
use OC\AppFramework\Utility\TimeFactory;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\RedirectResponse;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\Security\ISecureRandom;
use OCP\Security\ICrypto;
use OCP\Security\ICredentialsManager;

use OC\Authentication\Token\IProvider;
use OC\Security\SecureRandom;

use OCA\OIDCIdentityProvider\AppInfo\Application;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\AccessTokenMapper;
use OCA\OIDCIdentityProvider\Db\AuthorizationCode;
use OCA\OIDCIdentityProvider\Db\AuthorizationCodeMapper;
use OCA\OIDCIdentityProvider\Controller\LoginRedirectorController;
use OCA\OIDCIdentityProvider\Service\AuthorizationService;
use OCA\OIDCIdentityProvider\Service\AuthorizationTransactionService;
use OCA\OIDCIdentityProvider\Db\AccessToken;
use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\GroupMapper;
use OCA\OIDCIdentityProvider\Db\RedirectUri;
use OCA\OIDCIdentityProvider\Db\RedirectUriMapper;
use OCA\OIDCIdentityProvider\Db\UserConsentMapper;
use OCA\OIDCIdentityProvider\Http\FormPostResponse;
use OCA\OIDCIdentityProvider\Util\JwtGenerator;
use OCA\OIDCIdentityProvider\Service\RedirectUriService;
use OCA\OIDCIdentityProvider\Service\BackChannelLogoutService;
use OCA\OIDCIdentityProvider\Service\SessionManagementService;
use OCA\OIDCIdentityProvider\Service\CustomClaimService;
use OCA\OIDCIdentityProvider\Service\CredentialService;
use OCA\OIDCIdentityProvider\Db\CustomClaimMapper;

use Psr\Log\LoggerInterface;

class LoginRedirectorControllerTest extends TestCase {
    protected $controller;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IRequest */
    protected $request;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IURLGenerator */
    private $urlGenerator;
    /** @var \PHPUnit\Framework\MockObject\MockObject|ClientMapper */
    private $clientMapper;
    /** @var \PHPUnit\Framework\MockObject\MockObject|AccessTokenMapper  */
    private $accessTokenMapper;
    /** @var \PHPUnit\Framework\MockObject\MockObject|AuthorizationCodeMapper  */
    private $authorizationCodeMapper;
    /** @var \PHPUnit\Framework\MockObject\MockObject|RedirectUriMapper  */
    private $redirectUriMapper;
    /** @var \PHPUnit\Framework\MockObject\MockObject|UserConsentMapper  */
    private $userConsentMapper;
    /** @var \PHPUnit\Framework\MockObject\MockObject|GroupMapper  */
    private $groupMapper;
    /** @var \PHPUnit\Framework\MockObject\MockObject|ICredentialsManager */
    private $credentialsManager;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IGroupManager  */
    private $groupManager;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IL10N */
    private $l;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IL10NFactory */
    private $lFactory;
    /** @var \PHPUnit\Framework\MockObject\MockObject|ICrypto */
    private $crypto;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IProvider */
    private $tokenProvider;
    /** @var \PHPUnit\Framework\MockObject\MockObject|ISession */
    private $session;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IUserSession */
    private $userSession;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IAppConfig */
    private $appConfig;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IUserConfig */
    private $userConfig;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IConfig */
    private $config;
    /** @var LoggerInterface */
    private $logger;
    /** @var \PHPUnit\Framework\MockObject\MockObject|ISecureRandom */
    private $secureRandom;
    /** @var \PHPUnit\Framework\MockObject\MockObject|ITimeFactory */
    private $time;
    /** @var IDBConnection */
    private $db;
    /** @var JwtGenerator */
    private $jwtGenerator;
    /** @var \PHPUnit\Framework\MockObject\MockObject|RedirectUriService */
    private $redirectUriService;
    /** @var \PHPUnit\Framework\MockObject\MockObject|BackChannelLogoutService */
    private $backChannelLogoutService;
    /** @var \PHPUnit\Framework\MockObject\MockObject|SessionManagementService */
    private $sessionManagementService;
    private ?string $sessionStateToReturn = null;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IUserManager */
    private $userManager;
    /** @var \PHPUnit\Framework\MockObject\MockObject|ISubAdmin */
    private $subAdminManager;
    /** @var \PHPUnit\Framework\MockObject\MockObject|IAccountManager */
    private $accountManager;
    /** @var \PHPUnit\Framework\MockObject\MockObject|CustomClaimMapper  */
    private $customClaimMapper;
    /** @var \PHPUnit\Framework\MockObject\MockObject|CustomClaimService */
    private $customClaimService;
    /** @var CredentialService */
    private $credentialService;

    private $client;
    private AuthorizationTransactionService $transactions;
    private array $createdTransactions = [];

    public function setUp(): void {
        $this->db = $this->createMock(IDBConnection::class);
        $this->request = $this->createMock(IRequest::class);
        $this->urlGenerator = $this->createMock(IURLGenerator::class);
        $this->crypto = $this->createMock(ICrypto::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $this->appConfig = $this->createMock(IAppConfig::class);
        $this->userConfig = $this->createMock(IUserConfig::class);
        $this->config = $this->createMock(IConfig::class);
        $this->userManager = $this->createMock(IUserManager::class);
        $this->groupManager = $this->createMock(IGroupManager::class);
        $this->accountManager = $this->createMock(IAccountManager::class);
        $this->secureRandom = $this->secureRandom = Server::get(SecureRandom::class);
        $this->time = Server::get(TimeFactory::class);
        $this->tokenProvider = Server::get(IProvider::class);
        $this->session = $this->createMock(ISession::class);
        $this->userSession = $this->createMock(IUserSession::class);

        // Create redirectUriMapper with constructor arguments
        $this->redirectUriMapper = $this->createMock(RedirectUriMapper::class);
        $reflection1 = new \ReflectionClass(RedirectUriMapper::class);
        $constructor1 = $reflection1->getConstructor();
        $constructor1->invoke($this->redirectUriMapper, $this->db, $this->time, $this->appConfig);

        $this->customClaimMapper = $this->createMock(CustomClaimMapper::class);
        $this->subAdminManager = $this->createMock(ISubAdmin::class);

        // Create clientMapper with constructor arguments
        $this->clientMapper = $this->createMock(ClientMapper::class);
        $reflection2 = new \ReflectionClass(ClientMapper::class);
        $constructor2 = $reflection2->getConstructor();
        $constructor2->invoke($this->clientMapper, $this->db, $this->time, $this->appConfig, $this->redirectUriMapper, $this->customClaimMapper, $this->secureRandom, $this->logger);

        // Create accessTokenMapper with constructor arguments
        $this->accessTokenMapper = $this->createMock(AccessTokenMapper::class);
        $reflection3 = new \ReflectionClass(AccessTokenMapper::class);
        $constructor3 = $reflection3->getConstructor();
        $constructor3->invoke($this->accessTokenMapper, $this->db, $this->time, $this->appConfig);

        $this->authorizationCodeMapper = $this->createMock(AuthorizationCodeMapper::class);

        // Create groupMapper with constructor arguments
        $this->groupMapper = $this->createMock(GroupMapper::class);
        $reflection4 = new \ReflectionClass(GroupMapper::class);
        $constructor4 = $reflection4->getConstructor();
        $constructor4->invoke($this->groupMapper, $this->db, $this->groupManager);

        $this->userConsentMapper = $this->createMock(UserConsentMapper::class);
        $this->l = $this->createMock(IL10N::class);
        $this->lFactory = $this->createMock(L10nFactory::class);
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
        $this->credentialService = new CredentialService(
            $this->createMock(ICredentialsManager::class),
            $this->appConfig,
            $this->logger
        );
        $this->jwtGenerator = new JwtGenerator(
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
            $this->createMock(\OCA\OIDCIdentityProvider\Db\BackChannelSessionMapper::class)
        );
        $this->redirectUriService = new RedirectUriService(
            $this->logger
        );
        $this->backChannelLogoutService = $this->createMock(BackChannelLogoutService::class);
        $this->backChannelLogoutService
            ->method('registerClientSession')
            ->willReturn('test-session-id');
        $this->sessionManagementService = $this->createMock(SessionManagementService::class);
        $this->sessionManagementService->method('isSupported')->willReturn(true);
        $this->sessionManagementService
            ->method('generateSessionState')
            ->willReturnCallback(function (): string {
                if ($this->sessionStateToReturn === null) {
                    throw new \InvalidArgumentException('Session state disabled for legacy test expectation.');
                }
                return $this->sessionStateToReturn;
            });

        $this->transactions = $this->createMock(AuthorizationTransactionService::class);
        $this->transactions->method('create')->willReturnCallback(function (array $parameters, string $reason): string {
            $this->createdTransactions[] = [$parameters, $reason];
            return str_repeat('a', 64);
        });

        $this->controller = new LoginRedirectorController(
            'oidc',
            $this->request,
            new AuthorizationService(
                $this->request,
                $this->urlGenerator,
                $this->clientMapper,
                $this->groupMapper,
                $this->secureRandom,
                $this->session,
                $this->l,
                $this->time,
                $this->userSession,
                $this->groupManager,
                $this->accessTokenMapper,
                $this->authorizationCodeMapper,
                $this->redirectUriMapper,
                $this->userConsentMapper,
                $this->appConfig,
                $this->jwtGenerator,
                $this->redirectUriService,
                $this->backChannelLogoutService,
                $this->sessionManagementService,
                $this->logger,
                null,
                $this->transactions
            )
        );
    }

    public function testAuthorizeNotLoggedIn() {
        $client_id = 'ABCF23455';
        $state = '5348982';
        $response_type = 'code';
        $redirect_uri = 'http://callback/call-back';
        $scope = 'openid';
        $nonce = 'hdksio';
        $resource = null;
        $client = new Client();
        $client->id = 1;
        $this->clientMapper->method('getByIdentifier')->with($client_id)->willReturn($client);
        $uri = new RedirectUri();
        $uri->setRedirectUri($redirect_uri);
        $this->redirectUriMapper->method('getByClientId')->with(1)->willReturn([$uri]);

        // Simulate that user is not logged in
        $this->userSession
            ->method('isLoggedIn')
            ->willReturnCallBack (
                function () {
                    return false;
                }
            );
        // Simulate generating redirect url
        $this->urlGenerator
            ->method('linkToRoute')
            ->willReturnCallBack (
                function ($arg1, $arg2) {
                    switch ($arg1) {
                        case 'oidc.AuthorizationResume.resume':
                            $this->assertSame(['t' => str_repeat('a', 64)], $arg2);
                            return 'http://oidc.local/index-page';
                            break;
                        default:
                            return 'http://oidc.local/login-form';
                            break;
                    }
                }
            );

        $result = $this->controller->authorize(
            $client_id,
            $state,
            $response_type,
            $redirect_uri,
            $scope,
            $nonce,
            $resource
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals('http://oidc.local/login-form', $result->getRedirectURL());
        $this->assertSame('not_authenticated', $this->createdTransactions[0][1]);
        $this->assertSame($client_id, $this->createdTransactions[0][0]['client_id']);
        $this->assertSame($redirect_uri, $this->createdTransactions[0][0]['redirect_uri']);
    }

    public function testUnregisteredRedirectUriIsRejectedBeforeLoginWithoutTransaction(): void {
        $clientId = 'client1';
        $registeredUri = 'https://client.example.com/callback';
        $unregisteredUri = 'https://client.example.com/other';
        $client = new Client();
        $client->id = 1;
        $this->clientMapper->method('getByIdentifier')->with($clientId)->willReturn($client);

        $uri = new RedirectUri();
        $uri->setRedirectUri($registeredUri);
        $this->redirectUriMapper->method('getByClientId')->with(1)->willReturn([$uri]);
        $this->userSession->method('isLoggedIn')->willReturn(false);
        $this->transactions->expects($this->never())->method('create');
        $this->urlGenerator->expects($this->never())->method('linkToRoute');

        $response = $this->controller->authorize(
            $clientId, 'state-1', 'code', $unregisteredUri, 'openid', 'nonce-1'
        );

        $this->assertSame(Http::STATUS_FORBIDDEN, $response->getStatus());
        $this->assertInstanceOf(TemplateResponse::class, $response);
        $this->assertSame([], $this->createdTransactions);
    }

    public function testClientWithoutRedirectUriIsRejected(): void {
        $client = new Client();
        $client->id = 1;
        $this->clientMapper->method('getByIdentifier')->with('client1')->willReturn($client);
        $this->redirectUriMapper->method('getByClientId')->with(1)->willReturn([]);
        $this->userSession->method('isLoggedIn')->willReturn(true);
        $this->urlGenerator->expects($this->never())->method('linkToRoute');

        $response = $this->controller->authorize(
            'client1', 'state-1', 'code', 'https://attacker.example/callback', 'openid', 'nonce-1'
        );

        $this->assertSame(Http::STATUS_FORBIDDEN, $response->getStatus());
        $this->assertInstanceOf(TemplateResponse::class, $response);
        $this->assertSame([], $this->createdTransactions);
    }

    public function testAuthorizePromptNoneNotLoggedInReturnsLoginRequired() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(false);
        $this->session
            ->expects($this->never())
            ->method('set');
        $this->urlGenerator
            ->expects($this->never())
            ->method('linkToRoute');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->accessTokenMapper
            ->expects($this->never())
            ->method('insert');

        $result = $this->controller->authorize(
            $clientId,
            $state,
            'code',
            $redirectUri,
            'openid',
            'nonce-1',
            null,
            null,
            null,
            'none'
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals(
            $redirectUri . '?error=login_required&error_description=User%20is%20not%20logged%20in.&state=state-1&iss=' . rawurlencode($this->request->getServerProtocol() . '://' . $this->request->getServerHost() . $this->urlGenerator->getWebroot()),
            $result->getRedirectURL()
        );
    }

    public function testAuthorizePromptNoneNotLoggedInReturnsImplicitErrorInFragment() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code id_token',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(false);
        $this->session
            ->expects($this->never())
            ->method('set');
        $this->urlGenerator
            ->expects($this->never())
            ->method('linkToRoute');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->accessTokenMapper
            ->expects($this->never())
            ->method('insert');

        $result = $this->controller->authorize(
            $clientId,
            $state,
            'id_token',
            $redirectUri,
            'openid',
            'nonce-1',
            null,
            null,
            null,
            'none'
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals(
            $redirectUri . '#error=login_required&error_description=User%20is%20not%20logged%20in.&state=state-1&iss=' . rawurlencode($this->request->getServerProtocol() . '://' . $this->request->getServerHost() . $this->urlGenerator->getWebroot()),
            $result->getRedirectURL()
        );
    }

    public function testAuthorizeMissingNonceForImplicitFlowReturnsInvalidRequestInFragment() {
        $this->assertMissingNonceReturnsInvalidRequestInFragment('id_token');
    }

    public function testAuthorizeMissingNonceForHybridFlowReturnsInvalidRequestInFragment() {
        $this->assertMissingNonceReturnsInvalidRequestInFragment('code id_token');
    }

    public function testAuthorizeUsesStoredOidcAuthenticationTimeForAccessToken() {
        $this->sessionStateToReturn = 'session-state-1';
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';
        $authTime = 1234567890;

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $user = $this->createMock(\OCP\IUser::class);

        $user->method('isEnabled')->willReturn(true);
        $user
            ->method('getUID')
            ->willReturn('testuser');

        $jwtGenerator = $this->createMock(JwtGenerator::class);
        $jwtGenerator
            ->method('generateAccessToken')
            ->willReturn('access-token');

        $controller = new LoginRedirectorController(
            'oidc',
            $this->request,
            new AuthorizationService(
                $this->request,
                $this->urlGenerator,
                $this->clientMapper,
                $this->groupMapper,
                $this->secureRandom,
                $this->session,
                $this->l,
                $this->time,
                $this->userSession,
                $this->groupManager,
                $this->accessTokenMapper,
                $this->authorizationCodeMapper,
                $this->redirectUriMapper,
                $this->userConsentMapper,
                $this->appConfig,
                $jwtGenerator,
                $this->redirectUriService,
                $this->backChannelLogoutService,
                $this->sessionManagementService,
                $this->logger,
                null,
                $this->transactions
            )
        );

        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $this->userSession
            ->method('getUser')
            ->willReturn($user);
        $this->session
            ->method('get')
            ->willReturnCallback(function ($key) use ($authTime) {
                $values = [
                    'oidc_active_auth_user' => $this->userSession->getUser()->getUID(),
                    'oidc_active_auth_time' => $authTime,
                ];
                return $values[$key] ?? null;
            });
        $this->request
            ->method('getServerProtocol')
            ->willReturn('https');
        $this->request
            ->method('getServerHost')
            ->willReturn('server.example.com');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->groupMapper
            ->method('getGroupsByClientId')
            ->with(1)
            ->willReturn([]);
        $this->groupManager
            ->method('getUserGroups')
            ->with($user)
            ->willReturn([]);
        $this->userConsentMapper
            ->method('findByUserAndClient')
            ->with('testuser', 1)
            ->willReturn(null);
        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(function ($key, $default = '') {
                if ($key === Application::APP_CONFIG_ALLOW_USER_SETTINGS) {
                    return 'no';
                }
                return $default;
            });
        $this->accessTokenMapper
            ->expects($this->once())
            ->method('insert')
            ->willReturnCallback(function (AccessToken $accessToken) use ($authTime) {
                $this->assertSame($authTime, $accessToken->getAuthTime());
                $accessToken->id = 23;
                return $accessToken;
            });
        $this->authorizationCodeMapper
            ->expects($this->once())
            ->method('createForAccessToken')
            ->with(
                23,
                $this->isType('string'),
                $this->isType('int'),
                $redirectUri
            )
            ->willReturn(new AuthorizationCode());
        $this->backChannelLogoutService
            ->expects($this->once())
            ->method('hasCurrentClientSession')
            ->with($client)
            ->willReturn(false);
        $this->sessionManagementService
            ->expects($this->once())
            ->method('resetBrowserState');

        $result = $controller->authorize(
            $clientId,
            $state,
            'code',
            $redirectUri,
            'openid',
            'nonce-1',
            null,
            null,
            null,
            null,
            null
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertStringStartsWith($redirectUri . '?state=state-1&session_state=session-state-1&code=', $result->getRedirectURL());
    }

    public function testAuthorizeCodeFlowFormPostReturnsAutoSubmittingForm() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $user = $this->createMock(\OCP\IUser::class);

        $user->method('isEnabled')->willReturn(true);
        $user
            ->method('getUID')
            ->willReturn('testuser');

        $jwtGenerator = $this->createMock(JwtGenerator::class);
        $jwtGenerator
            ->method('generateAccessToken')
            ->willReturn('access-token');

        $controller = new LoginRedirectorController(
            'oidc',
            $this->request,
            new AuthorizationService(
                $this->request,
                $this->urlGenerator,
                $this->clientMapper,
                $this->groupMapper,
                $this->secureRandom,
                $this->session,
                $this->l,
                $this->time,
                $this->userSession,
                $this->groupManager,
                $this->accessTokenMapper,
                $this->authorizationCodeMapper,
                $this->redirectUriMapper,
                $this->userConsentMapper,
                $this->appConfig,
                $jwtGenerator,
                $this->redirectUriService,
                $this->backChannelLogoutService,
                $this->sessionManagementService,
                $this->logger,
                null,
                $this->transactions
            )
        );

        $this->request
            ->method('getParam')
            ->willReturnCallback(function ($key) {
                return $key === 'response_mode' ? 'form_post' : null;
            });
        $this->request
            ->method('getServerProtocol')
            ->willReturn('https');
        $this->request
            ->method('getServerHost')
            ->willReturn('server.example.com');
        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $this->userSession
            ->method('getUser')
            ->willReturn($user);
        $this->session
            ->method('get')
            ->willReturnCallback(function ($key) {
                $values = [
                    'oidc_active_auth_user' => $this->userSession->getUser()->getUID(),
                    'oidc_active_auth_time' => 1234567890,
                ];
                return $values[$key] ?? null;
            });
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->groupMapper
            ->method('getGroupsByClientId')
            ->with(1)
            ->willReturn([]);
        $this->groupManager
            ->method('getUserGroups')
            ->with($user)
            ->willReturn([]);
        $this->userConsentMapper
            ->method('findByUserAndClient')
            ->with('testuser', 1)
            ->willReturn(null);
        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(function ($key, $default = '') {
                if ($key === Application::APP_CONFIG_ALLOW_USER_SETTINGS) {
                    return 'no';
                }
                return $default;
            });
        $this->accessTokenMapper
            ->expects($this->once())
            ->method('insert')
            ->willReturnCallback(function (AccessToken $accessToken) {
                $accessToken->id = 23;
                return $accessToken;
            });
        $this->authorizationCodeMapper
            ->expects($this->once())
            ->method('createForAccessToken')
            ->with(
                23,
                $this->isType('string'),
                $this->isType('int'),
                $redirectUri
            )
            ->willReturn(new AuthorizationCode());
        $this->backChannelLogoutService
            ->expects($this->once())
            ->method('hasCurrentClientSession')
            ->with($client)
            ->willReturn(true);
        $this->sessionManagementService
            ->expects($this->never())
            ->method('resetBrowserState');
        $this->sessionManagementService
            ->expects($this->once())
            ->method('applyBrowserStateCookie')
            ->with($this->isInstanceOf(FormPostResponse::class));

        $result = $controller->authorize(
            $clientId,
            $state,
            'code',
            $redirectUri,
            'openid',
            'nonce-1'
        );

        $this->assertInstanceOf(FormPostResponse::class, $result);
        $this->assertEquals(Http::STATUS_OK, $result->getStatus(), 'Status Code does not match!');

        $html = $result->render();
        $this->assertStringContainsString('<form method="post" action="' . $redirectUri . '">', $html);
        $this->assertStringContainsString('<input type="hidden" name="state" value="state-1">', $html);
        $this->assertMatchesRegularExpression('/<input type="hidden" name="code" value="[A-Za-z0-9]+">/', $html);
        $this->assertStringContainsString('document.forms[0].submit()', $html);
    }

    public function testAuthorizePromptNoneFormPostReturnsLoginRequiredForm() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->request
            ->method('getParam')
            ->willReturnCallback(function ($key) {
                return $key === 'response_mode' ? 'form_post' : null;
            });
        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(false);
        $this->session
            ->expects($this->never())
            ->method('set');
        $this->urlGenerator
            ->expects($this->never())
            ->method('linkToRoute');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->accessTokenMapper
            ->expects($this->never())
            ->method('insert');

        $result = $this->controller->authorize(
            $clientId,
            $state,
            'code',
            $redirectUri,
            'openid',
            'nonce-1',
            null,
            null,
            null,
            'none'
        );

        $this->assertInstanceOf(FormPostResponse::class, $result);
        $this->assertEquals(Http::STATUS_OK, $result->getStatus(), 'Status Code does not match!');

        $html = $result->render();
        $this->assertStringContainsString('<form method="post" action="' . $redirectUri . '">', $html);
        $this->assertStringContainsString('<input type="hidden" name="error" value="login_required">', $html);
        $this->assertStringContainsString('<input type="hidden" name="error_description" value="User is not logged in.">', $html);
        $this->assertStringContainsString('<input type="hidden" name="state" value="state-1">', $html);
    }

    public function testAuthorizeMissingResponseTypeFormPostReturnsErrorForm() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->request
            ->method('getParam')
            ->willReturnCallback(function ($key) {
                return $key === 'response_mode' ? 'form_post' : null;
            });
        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $this->session
            ->method('get')
            ->willReturnCallback(function ($key) {
                $values = [
                    'oidc_active_auth_user' => $this->userSession->getUser()->getUID(),
                    'oidc_active_auth_time' => 1234567890,
                ];
                return $values[$key] ?? null;
            });
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->accessTokenMapper
            ->expects($this->never())
            ->method('insert');

        $result = $this->controller->authorize(
            $clientId,
            $state,
            '',
            $redirectUri,
            'openid',
            'nonce-1'
        );

        $this->assertInstanceOf(FormPostResponse::class, $result);
        $this->assertEquals(Http::STATUS_OK, $result->getStatus(), 'Status Code does not match!');

        $html = $result->render();
        $this->assertStringContainsString('<form method="post" action="' . $redirectUri . '">', $html);
        $this->assertStringContainsString('<input type="hidden" name="error" value="invalid_request">', $html);
        $this->assertStringContainsString('<input type="hidden" name="error_description" value="Missing response_type">', $html);
        $this->assertStringContainsString('<input type="hidden" name="state" value="state-1">', $html);
    }

    public function testAuthorizeHybridSuccessReturnsFrontChannelValuesInFragment() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code id_token',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $user = $this->createMock(\OCP\IUser::class);

        $user->method('isEnabled')->willReturn(true);
        $user
            ->method('getUID')
            ->willReturn('testuser');

        $jwtGenerator = $this->createMock(JwtGenerator::class);
        $jwtGenerator
            ->method('generateAccessToken')
            ->willReturn('access-token');
        $jwtGenerator
            ->expects($this->once())
            ->method('generateIdToken')
            ->with(
                $this->isInstanceOf(AccessToken::class),
                $client,
                'https',
                'server.example.com',
                false,
                false,
                $this->isType('string')
            )
            ->willReturn('id-token');

        $controller = new LoginRedirectorController(
            'oidc',
            $this->request,
            new AuthorizationService(
                $this->request,
                $this->urlGenerator,
                $this->clientMapper,
                $this->groupMapper,
                $this->secureRandom,
                $this->session,
                $this->l,
                $this->time,
                $this->userSession,
                $this->groupManager,
                $this->accessTokenMapper,
                $this->authorizationCodeMapper,
                $this->redirectUriMapper,
                $this->userConsentMapper,
                $this->appConfig,
                $jwtGenerator,
                $this->redirectUriService,
                $this->backChannelLogoutService,
                $this->sessionManagementService,
                $this->logger,
                null,
                $this->transactions
            )
        );

        $this->request
            ->method('getServerProtocol')
            ->willReturn('https');
        $this->request
            ->method('getServerHost')
            ->willReturn('server.example.com');
        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $this->userSession
            ->method('getUser')
            ->willReturn($user);
        $this->session
            ->method('get')
            ->willReturnCallback(function ($key) {
                $values = [
                    'oidc_active_auth_user' => $this->userSession->getUser()->getUID(),
                    'oidc_active_auth_time' => 1234567890,
                ];
                return $values[$key] ?? null;
            });
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->groupMapper
            ->method('getGroupsByClientId')
            ->with(1)
            ->willReturn([]);
        $this->groupManager
            ->method('getUserGroups')
            ->with($user)
            ->willReturn([]);
        $this->userConsentMapper
            ->method('findByUserAndClient')
            ->with('testuser', 1)
            ->willReturn(null);
        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(function ($key, $default = '') {
                if ($key === Application::APP_CONFIG_ALLOW_USER_SETTINGS) {
                    return 'no';
                }
                return $default;
            });
        $this->accessTokenMapper
            ->expects($this->once())
            ->method('insert')
            ->willReturnCallback(function (AccessToken $accessToken) {
                $accessToken->id = 23;
                return $accessToken;
            });
        $this->authorizationCodeMapper
            ->expects($this->once())
            ->method('createForAccessToken')
            ->with(
                23,
                $this->isType('string'),
                $this->isType('int'),
                $redirectUri
            )
            ->willReturn(new AuthorizationCode());

        $result = $controller->authorize(
            $clientId,
            $state,
            'code id_token',
            $redirectUri,
            'openid',
            'nonce-1'
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $redirectUrl = $result->getRedirectURL();
        $this->assertStringStartsWith($redirectUri . '#state=state-1&code=', $redirectUrl);
        $this->assertStringContainsString('&id_token=id-token', $redirectUrl);
        $this->assertStringNotContainsString('?state=', $redirectUrl);
        $this->assertStringNotContainsString('token_type=', $redirectUrl);
    }

    public function testAuthorizeStoresRequestedClaimsForCodeFlow() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';
        $claims = json_encode([
            'id_token' => [
                'preferred_username' => null,
                'email' => [
                    'essential' => true,
                ],
            ],
            'userinfo' => [
                'name' => null,
            ],
        ]);

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid profile email',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $user = $this->createMock(\OCP\IUser::class);

        $user->method('isEnabled')->willReturn(true);
        $user
            ->method('getUID')
            ->willReturn('testuser');

        $jwtGenerator = $this->createMock(JwtGenerator::class);
        $jwtGenerator
            ->method('generateAccessToken')
            ->willReturn('access-token');

        $controller = new LoginRedirectorController(
            'oidc',
            $this->request,
            new AuthorizationService(
                $this->request,
                $this->urlGenerator,
                $this->clientMapper,
                $this->groupMapper,
                $this->secureRandom,
                $this->session,
                $this->l,
                $this->time,
                $this->userSession,
                $this->groupManager,
                $this->accessTokenMapper,
                $this->authorizationCodeMapper,
                $this->redirectUriMapper,
                $this->userConsentMapper,
                $this->appConfig,
                $jwtGenerator,
                $this->redirectUriService,
                $this->backChannelLogoutService,
                $this->sessionManagementService,
                $this->logger,
                null,
                $this->transactions
            )
        );

        $this->request
            ->method('getParam')
            ->willReturnCallback(function ($key) use ($claims) {
                return $key === 'claims' ? $claims : null;
            });
        $this->request
            ->method('getServerProtocol')
            ->willReturn('https');
        $this->request
            ->method('getServerHost')
            ->willReturn('server.example.com');
        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $this->userSession
            ->method('getUser')
            ->willReturn($user);
        $this->session
            ->method('get')
            ->willReturnCallback(function ($key) {
                $values = [
                    'oidc_active_auth_user' => $this->userSession->getUser()->getUID(),
                    'oidc_active_auth_time' => 1234567890,
                ];
                return $values[$key] ?? null;
            });
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->groupMapper
            ->method('getGroupsByClientId')
            ->with(1)
            ->willReturn([]);
        $this->groupManager
            ->method('getUserGroups')
            ->with($user)
            ->willReturn([]);
        $this->userConsentMapper
            ->method('findByUserAndClient')
            ->with('testuser', 1)
            ->willReturn(null);
        $this->appConfig
            ->method('getAppValueString')
            ->willReturnCallback(function ($key, $default = '') {
                if ($key === Application::APP_CONFIG_ALLOW_USER_SETTINGS) {
                    return 'no';
                }
                return $default;
            });
        $this->accessTokenMapper
            ->expects($this->once())
            ->method('insert')
            ->willReturnCallback(function (AccessToken $accessToken) {
                $this->assertSame(
                    [
                        'preferred_username' => null,
                        'email' => [
                            'essential' => true,
                        ],
                    ],
                    json_decode($accessToken->getIdTokenClaims(), true)
                );
                $this->assertSame(
                    [
                        'name' => null,
                    ],
                    json_decode($accessToken->getUserinfoClaims(), true)
                );

                $accessToken->id = 23;
                return $accessToken;
            });
        $this->authorizationCodeMapper
            ->expects($this->once())
            ->method('createForAccessToken')
            ->with(
                23,
                $this->isType('string'),
                $this->isType('int'),
                $redirectUri
            )
            ->willReturn(new AuthorizationCode());

        $result = $controller->authorize(
            $clientId,
            $state,
            'code',
            $redirectUri,
            'openid profile email',
            'nonce-1',
            null,
            null,
            null,
            null,
            null
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertStringStartsWith($redirectUri . '?state=state-1&code=', $result->getRedirectURL());
    }

    public function testAuthorizeMaxAgeExceededForcesReauthentication() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $time = $this->createMock(ITimeFactory::class);
        $time
            ->method('getTime')
            ->willReturn(2000);

        $controller = new LoginRedirectorController(
            'oidc',
            $this->request,
            new AuthorizationService(
                $this->request,
                $this->urlGenerator,
                $this->clientMapper,
                $this->groupMapper,
                $this->secureRandom,
                $this->session,
                $this->l,
                $time,
                $this->userSession,
                $this->groupManager,
                $this->accessTokenMapper,
                $this->authorizationCodeMapper,
                $this->redirectUriMapper,
                $this->userConsentMapper,
                $this->appConfig,
                $this->jwtGenerator,
                $this->redirectUriService,
                $this->backChannelLogoutService,
                $this->sessionManagementService,
                $this->logger,
                null,
                $this->transactions
            )
        );

        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $reauthUser = $this->createMock(\OCP\IUser::class);
        $reauthUser->method('isEnabled')->willReturn(true);
        $reauthUser->method('getUID')->willReturn('user1');
        $this->userSession->method('getUser')->willReturn($reauthUser);
        $this->userSession
            ->expects($this->once())
            ->method('logout');
        $reauthState = ['1' => 'sid-preserved'];
        $this->backChannelLogoutService
            ->expects($this->once())
            ->method('prepareReauthentication')
            ->with('user1')
            ->willReturn(['user_id' => 'user1', 'sessions' => $reauthState]);
        $this->backChannelLogoutService
            ->expects($this->once())
            ->method('storePendingReauthentication')
            ->with(['user_id' => 'user1', 'sessions' => $reauthState]);
        $this->backChannelLogoutService
            ->expects($this->never())
            ->method('logout');
        $this->session
            ->method('get')
            ->willReturnCallback(function ($key) {
                $values = [
                    'oidc_active_auth_user' => $this->userSession->getUser()->getUID(),
                    'oidc_active_auth_time' => 1000,
                ];
                return $values[$key] ?? null;
            });
        $this->session->expects($this->never())->method('set');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->urlGenerator
            ->method('linkToRoute')
            ->willReturnCallback(function ($route) {
                if ($route === 'oidc.AuthorizationResume.resume') {
                    return '/index.php/apps/oidc/resume?t=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
                }
                if ($route === 'core.login.showLoginForm') {
                    return '/index.php/login?redirect_url=/index.php/apps/oidc/resume?t=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
                }
                return '/unexpected';
            });
        $this->accessTokenMapper
            ->expects($this->never())
            ->method('insert');

        $result = $controller->authorize(
            $clientId,
            $state,
            'code',
            $redirectUri,
            'openid',
            'nonce-1',
            null,
            null,
            null,
            null,
            '1'
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals(
            '/index.php/login?redirect_url=/index.php/apps/oidc/resume?t=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            $result->getRedirectURL()
        );
        $this->assertSame('max_age', $this->createdTransactions[0][1]);
    }

    public function testAuthorizePromptLoginForcesReauthentication() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $reauthUser = $this->createMock(\OCP\IUser::class);
        $reauthUser->method('isEnabled')->willReturn(true);
        $reauthUser->method('getUID')->willReturn('user1');
        $this->userSession->method('getUser')->willReturn($reauthUser);
        $this->userSession
            ->expects($this->once())
            ->method('logout');
        $reauthState = ['1' => 'sid-preserved'];
        $this->backChannelLogoutService
            ->expects($this->once())
            ->method('prepareReauthentication')
            ->with('user1')
            ->willReturn(['user_id' => 'user1', 'sessions' => $reauthState]);
        $this->backChannelLogoutService
            ->expects($this->once())
            ->method('storePendingReauthentication')
            ->with(['user_id' => 'user1', 'sessions' => $reauthState]);
        $this->backChannelLogoutService
            ->expects($this->never())
            ->method('logout');
        $this->session
            ->method('get')
            ->willReturnCallback(function ($key) {
                $values = [
                    'oidc_active_auth_user' => $this->userSession->getUser()->getUID(),
                    'oidc_active_auth_time' => 2000,
                ];
                return $values[$key] ?? null;
            });
        $this->session->expects($this->never())->method('set');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->urlGenerator
            ->method('linkToRoute')
            ->willReturnCallback(function ($route) {
                if ($route === 'oidc.AuthorizationResume.resume') {
                    return '/index.php/apps/oidc/resume?t=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
                }
                if ($route === 'core.login.showLoginForm') {
                    return '/index.php/login?redirect_url=/index.php/apps/oidc/resume?t=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
                }
                return '/unexpected';
            });
        $this->accessTokenMapper
            ->expects($this->never())
            ->method('insert');

        $result = $this->controller->authorize(
            $clientId,
            $state,
            'code',
            $redirectUri,
            'openid',
            'nonce-1',
            null,
            null,
            null,
            'login'
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals(
            '/index.php/login?redirect_url=/index.php/apps/oidc/resume?t=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            $result->getRedirectURL()
        );
        $this->assertSame('prompt_login', $this->createdTransactions[0][1]);
    }

    public function testAuthorizeRejectsUnsupportedRequestObject() {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->request
            ->method('getParam')
            ->willReturnCallback(function ($key) {
                return $key === 'request' ? 'eyJhbGciOiJub25lIn0.e30.' : null;
            });

        $result = $this->controller->authorize(
            $clientId,
            $state,
            'code',
            $redirectUri,
            'openid',
            'nonce-1'
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals(
            $redirectUri . '?error=request_not_supported&error_description=Request%20object%20parameter%20is%20not%20supported.&state=state-1&iss=' . rawurlencode($this->request->getServerProtocol() . '://' . $this->request->getServerHost() . $this->urlGenerator->getWebroot()),
            $result->getRedirectURL()
        );
    }

    public function testAuthorizeRejectsUnsupportedRequestObjectWithFormPostFromRequestObject() {
        $clientId = 'client1';
        $redirectUri = 'https://client.example.com/callback';
        $requestObjectPayload = rtrim(strtr(base64_encode(json_encode([
            'state' => 'request-object-state',
            'response_mode' => 'form_post',
        ]) ?: '{}'), '+/', '-_'), '=');
        $requestObject = 'eyJhbGciOiJub25lIn0.' . $requestObjectPayload . '.';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->userSession
            ->expects($this->never())
            ->method('isLoggedIn');
        $this->session
            ->expects($this->never())
            ->method('set');
        $this->urlGenerator
            ->expects($this->never())
            ->method('linkToRoute');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->request
            ->method('getParam')
            ->willReturnCallback(function ($key) use ($requestObject) {
                return $key === 'request' ? $requestObject : null;
            });

        $result = $this->controller->authorize(
            $clientId,
            null,
            'code',
            $redirectUri,
            'openid',
            'nonce-1'
        );

        $this->assertInstanceOf(FormPostResponse::class, $result);
        $this->assertEquals(Http::STATUS_OK, $result->getStatus(), 'Status Code does not match!');

        $html = $result->render();
        $this->assertStringContainsString('<form method="post" action="' . $redirectUri . '">', $html);
        $this->assertStringContainsString('<input type="hidden" name="error" value="request_not_supported">', $html);
        $this->assertStringContainsString('<input type="hidden" name="error_description" value="Request object parameter is not supported.">', $html);
        $this->assertStringContainsString('<input type="hidden" name="state" value="request-object-state">', $html);
    }

    public function testAuthorizeRejectsUnsupportedImplicitRequestObjectInFragmentWithRequestObjectState() {
        $clientId = 'client1';
        $redirectUri = 'https://client.example.com/callback';
        $requestObjectPayload = rtrim(strtr(base64_encode(json_encode([
            'state' => 'request-object-state',
        ]) ?: '{}'), '+/', '-_'), '=');
        $requestObject = 'eyJhbGciOiJub25lIn0.' . $requestObjectPayload . '.';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code id_token',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->userSession
            ->expects($this->never())
            ->method('isLoggedIn');
        $this->session
            ->expects($this->never())
            ->method('set');
        $this->urlGenerator
            ->expects($this->never())
            ->method('linkToRoute');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->request
            ->method('getParam')
            ->willReturnCallback(function ($key) use ($requestObject) {
                return $key === 'request' ? $requestObject : null;
            });

        $result = $this->controller->authorize(
            $clientId,
            null,
            'id_token',
            $redirectUri,
            'openid',
            'nonce-1'
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals(
            $redirectUri . '#error=request_not_supported&error_description=Request%20object%20parameter%20is%20not%20supported.&state=request-object-state&iss=' . rawurlencode($this->request->getServerProtocol() . '://' . $this->request->getServerHost() . $this->urlGenerator->getWebroot()),
            $result->getRedirectURL()
        );
    }

    public function testAuthorizeRejectsUnsupportedRequestObjectBeforeLogin() {
        $clientId = 'client1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->userSession
            ->expects($this->never())
            ->method('isLoggedIn');
        $this->session
            ->expects($this->never())
            ->method('set');
        $this->urlGenerator
            ->expects($this->never())
            ->method('linkToRoute');
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->request
            ->method('getParam')
            ->willReturnCallback(function ($key) {
                return $key === 'request' ? 'eyJhbGciOiJub25lIn0.e30.' : null;
            });

        $result = $this->controller->authorize(
            $clientId,
            null,
            'code',
            $redirectUri,
            'openid',
            null
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals(
            $redirectUri . '?error=request_not_supported&error_description=Request%20object%20parameter%20is%20not%20supported.&iss=' . rawurlencode($this->request->getServerProtocol() . '://' . $this->request->getServerHost() . $this->urlGenerator->getWebroot()),
            $result->getRedirectURL()
        );
    }

    public function testAuthorizationErrorResponseIncludesSessionStateWhenSupported(): void {
        $this->sessionStateToReturn = 'session-state-error';
        $this->request->method('getParam')->willReturnCallback(
            static fn (string $name, mixed $default = null): mixed => $name === 'client_id' ? 'client-1' : $default
        );
        $this->sessionManagementService->expects($this->once())
            ->method('applyBrowserStateCookie');

        $method = new \ReflectionMethod(AuthorizationService::class, 'createAuthorizationErrorRedirect');
        $method->setAccessible(true);
        $response = $method->invoke(
            (new \ReflectionProperty(LoginRedirectorController::class, 'authorizationService'))->getValue($this->controller),
            'https://rp.example/callback',
            'invalid_request',
            'bad request',
            'state-1',
            'code',
            'query'
        );

        $this->assertInstanceOf(RedirectResponse::class, $response);
        $this->assertStringContainsString('session_state=session-state-error', $response->getRedirectURL());
    }

    private function assertMissingNonceReturnsInvalidRequestInFragment(string $responseType): void {
        $clientId = 'client1';
        $state = 'state-1';
        $redirectUri = 'https://client.example.com/callback';

        $client = new Client(
            'Test Client',
            [$redirectUri],
            'RS256',
            'confidential',
            'code id_token',
            'opaque',
            'openid',
            '',
            false
        );
        $client->id = 1;
        $client->setClientIdentifier($clientId);

        $registeredRedirectUri = new RedirectUri();
        $registeredRedirectUri->setClientId(1);
        $registeredRedirectUri->setRedirectUri($redirectUri);

        $this->userSession
            ->method('isLoggedIn')
            ->willReturn(true);
        $this->session
            ->method('get')
            ->willReturnCallback(function ($key) {
                $values = [
                    'oidc_active_auth_user' => $this->userSession->getUser()->getUID(),
                    'oidc_active_auth_time' => 1234567890,
                ];
                return $values[$key] ?? null;
            });
        $this->clientMapper
            ->method('getByIdentifier')
            ->with($clientId)
            ->willReturn($client);
        $this->redirectUriMapper
            ->method('getByClientId')
            ->with(1)
            ->willReturn([$registeredRedirectUri]);
        $this->accessTokenMapper
            ->expects($this->never())
            ->method('insert');

        $result = $this->controller->authorize(
            $clientId,
            $state,
            $responseType,
            $redirectUri,
            'openid',
            null
        );

        $this->assertEquals(Http::STATUS_SEE_OTHER, $result->getStatus(), 'Status Code does not match!');
        $this->assertEquals(
            $redirectUri . '#error=invalid_request&error_description=Missing%20nonce&state=state-1&iss=' . rawurlencode($this->request->getServerProtocol() . '://' . $this->request->getServerHost() . $this->urlGenerator->getWebroot()),
            $result->getRedirectURL()
        );
    }

    public function testHtmlErrorResponseUsesExistingTemplateAndExplicitStatus(): void {
        $method = new \ReflectionMethod(AuthorizationService::class, 'createHtmlErrorResponse');

        foreach ([Http::STATUS_BAD_REQUEST, Http::STATUS_INTERNAL_SERVER_ERROR] as $status) {
            $response =  $method->invoke((new \ReflectionProperty(LoginRedirectorController::class, 'authorizationService'))->getValue($this->controller), 'Authorization failed.', $status);

            $this->assertSame('error', $response->getTemplateName());
            $this->assertSame(TemplateResponse::RENDER_AS_ERROR, $response->getRenderAs());
            $this->assertSame($status, $response->getStatus());
            $this->assertSame('Authorization failed.', $response->getParams()['errors'][0]['error']);
        }
    }

}
