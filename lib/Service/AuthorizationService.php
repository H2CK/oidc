<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2022-2026 Thorsten Jagel <dev@jagel.net>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Service;

use OCA\OIDCIdentityProvider\AppInfo\Application;
use OCA\OIDCIdentityProvider\Exceptions\ClientNotFoundException;
use OCA\OIDCIdentityProvider\Exceptions\JwtCreationErrorException;
use OCA\OIDCIdentityProvider\Exceptions\RedirectUriValidationException;
use OCA\OIDCIdentityProvider\Http\FormPostResponse;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\RedirectResponse;
use OCP\AppFramework\Http\Response;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\Security\ISecureRandom;
use OCP\IUserSession;
use OCP\IL10N;
use OCP\IRequest;
use OCP\ISession;
use OCP\IURLGenerator;
use OCP\Server;
use OCP\IGroup;
use OCP\IGroupManager;
use OCP\AppFramework\Utility\ITimeFactory;
use OCA\OIDCIdentityProvider\Db\AccessTokenMapper;
use OCA\OIDCIdentityProvider\Db\AuthorizationCodeMapper;
use OCA\OIDCIdentityProvider\Db\AccessToken;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\GroupMapper;
use OCA\OIDCIdentityProvider\Db\Group;
use OCA\OIDCIdentityProvider\Db\RedirectUriMapper;
use OCA\OIDCIdentityProvider\Db\RedirectUri;
use OCA\OIDCIdentityProvider\Db\UserConsentMapper;
use OCA\OIDCIdentityProvider\Db\UserConsent;
use OCA\OIDCIdentityProvider\Util\JwtGenerator;
use OCP\AppFramework\Services\IAppConfig;
use Psr\Log\LoggerInterface;

class AuthorizationService
{
    private AuthenticationTimeService $authenticationTime;
    private IRequest $request;
    private AuthorizationTransactionService $transactions;
    /** @var IURLGenerator */
    private $urlGenerator;
    /** @var ClientMapper */
    private $clientMapper;
    /** @var GroupMapper */
    private $groupMapper;
    /** @var AccessTokenMapper */
    private $accessTokenMapper;
    /** @var AuthorizationCodeMapper */
    private $authorizationCodeMapper;
    /** @var RedirectUriMapper */
    private $redirectUriMapper;
    /** @var UserConsentMapper */
    private $userConsentMapper;
    /** @var ISecureRandom */
    private $random;
    /** @var ISession */
    private $session;
    /** @var IL10N */
    private $l;
    /** @var ITimeFactory */
    private $time;
    /** @var IUserSession */
    private $userSession;
    /** @var IGroupManager */
    private $groupManager;
    /** @var IAppConfig */
    private $appConfig;
    /** @var JwtGenerator */
    private $jwtGenerator;
    /** @var RedirectUriService */
    private $redirectUriService;
    /** @var BackChannelLogoutService */
    private $backChannelLogoutService;
    /** @var LoggerInterface */
    private $logger;
    /** @var SessionManagementService */
    private $sessionManagementService;
    /** @var ScopeCeilingService */
    private $scopeCeiling;
    private ?string $authorizationClientId = null;

    /**
     * @param IRequest $request
     * @param IURLGenerator $urlGenerator
     * @param ClientMapper $clientMapper
     * @param GroupMapper $groupMapper
     * @param ISecureRandom $random
     * @param ISession $session
     * @param IL10N $l
     * @param ITimeFactory $time
     * @param IUserSession $userSession
     * @param IGroupManager $groupManager
     * @param AccessTokenMapper $accessTokenMapper
     * @param AuthorizationCodeMapper $authorizationCodeMapper
     * @param RedirectUriMapper $redirectUriMapper
     * @param UserConsentMapper $userConsentMapper
     * @param IAppConfig $appConfig
     * @param JwtGenerator $jwtGenerator
     * @param RedirectUriService $redirectUriService
     * @param BackChannelLogoutService $backChannelLogoutService
     * @param LoggerInterface $loggerInterface
     */
    public function __construct(
                    IRequest $request,
                    IURLGenerator $urlGenerator,
                    ClientMapper $clientMapper,
                    GroupMapper $groupMapper,
                    ISecureRandom $random,
                    ISession $session,
                    IL10N $l,
                    ITimeFactory $time,
                    IUserSession $userSession,
                    IGroupManager $groupManager,
                    AccessTokenMapper $accessTokenMapper,
                    AuthorizationCodeMapper $authorizationCodeMapper,
                    RedirectUriMapper $redirectUriMapper,
                    UserConsentMapper $userConsentMapper,
                    IAppConfig $appConfig,
                    JwtGenerator $jwtGenerator,
                    RedirectUriService $redirectUriService,
                    BackChannelLogoutService $backChannelLogoutService,
                    SessionManagementService $sessionManagementService,
                    LoggerInterface $logger,
                    ?ScopeCeilingService $scopeCeiling = null,
                    ?AuthorizationTransactionService $transactions = null
                    )
        {
        $this->authenticationTime = new AuthenticationTimeService($session, $time, $userSession);
        $this->request = $request;
        $this->urlGenerator = $urlGenerator;
        $this->clientMapper = $clientMapper;
        $this->groupMapper = $groupMapper;
        $this->random = $random;
        $this->session = $session;
        $this->l = $l;
        $this->time = $time;
        $this->userSession = $userSession;
        $this->groupManager = $groupManager;
        $this->accessTokenMapper = $accessTokenMapper;
        $this->authorizationCodeMapper = $authorizationCodeMapper;
        $this->redirectUriMapper = $redirectUriMapper;
        $this->userConsentMapper = $userConsentMapper;
        $this->appConfig = $appConfig;
        $this->jwtGenerator = $jwtGenerator;
        $this->redirectUriService = $redirectUriService;
        $this->backChannelLogoutService = $backChannelLogoutService;
        $this->sessionManagementService = $sessionManagementService;
        $this->logger = $logger;
        $this->scopeCeiling = $scopeCeiling ?? Server::get(ScopeCeilingService::class);
        $this->transactions = $transactions ?? Server::get(AuthorizationTransactionService::class);
    }


    private function forceOidcReauthentication(
        string $clientId,
        ?string $state,
        string $responseType,
        ?string $redirectUri,
        ?string $scope,
        ?string $nonce,
        ?string $resource,
        ?string $codeChallenge,
        ?string $codeChallengeMethod,
        ?string $prompt,
        ?string $maxAge,
        ?string $responseMode,
        ?string $claims,
        string $logMessage,
        string $reason,
    ): Response {
        $currentUser = $this->userSession->getUser();
        if ($currentUser === null) {
            return $this->redirectToLoginAfterOidcAuthentication(
                $clientId, $state, $responseType, $redirectUri, $scope, $nonce, $resource,
                $codeChallenge, $codeChallengeMethod, $prompt, $maxAge, $responseMode, $claims, $logMessage, $reason
            );
        }

        $reauthenticationState = $this->backChannelLogoutService->prepareReauthentication($currentUser->getUID());
        try {
            $this->userSession->logout();
        } catch (\Throwable $e) {
            $this->backChannelLogoutService->cancelReauthentication();
            throw $e;
        }
        $this->backChannelLogoutService->storePendingReauthentication($reauthenticationState);

        return $this->redirectToLoginAfterOidcAuthentication(
            $clientId,
            $state,
            $responseType,
            $redirectUri,
            $scope,
            $nonce,
            $resource,
            $codeChallenge,
            $codeChallengeMethod,
            $prompt,
            $maxAge,
            $responseMode,
            $claims,
            $logMessage,
            $reason,
        );
    }

    /** Validate the redirect/client identity before storing an incoming POST. */
    public function validateHandoff(array $parameters): ?Response {
        $client = $this->loadAuthorizationClient($parameters['client_id'] ?? null);
        if ($client instanceof Response) {
            return $client;
        }
        return $this->validateAuthorizationRedirectUri($client, $parameters['client_id'], $parameters['redirect_uri'] ?? null);
    }

    /** @param array<string, mixed> $parameters */
    public function process(array $parameters, bool $freshLogin = false, ?int $authenticatedAt = null, bool $consentObtained = false): Response
    {
        $client_id = $parameters['client_id'] ?? null;
        $state = $parameters['state'] ?? null;
        $response_type = $parameters['response_type'] ?? null;
        $redirect_uri = $parameters['redirect_uri'] ?? null;
        $scope = $parameters['scope'] ?? null;
        $nonce = $parameters['nonce'] ?? null;
        $resource = $parameters['resource'] ?? null;
        $code_challenge = $parameters['code_challenge'] ?? null;
        $code_challenge_method = $parameters['code_challenge_method'] ?? null;
        $prompt = $parameters['prompt'] ?? null;
        $max_age = $parameters['max_age'] ?? null;
        $claims = $parameters['claims'] ?? null;
        $response_mode = $parameters['response_mode'] ?? null;
        $this->authorizationClientId = is_string($client_id) ? $client_id : null;

        $unsupportedRequestParameterResponse = $this->rejectUnsupportedRequestParameters(
            $client_id,
            $redirect_uri,
            $state,
            $response_type,
            $response_mode,
            $parameters['request'] ?? null,
            $parameters['request_uri'] ?? null
        );
        if ($unsupportedRequestParameterResponse !== null) {
            return $unsupportedRequestParameterResponse;
        }

        if (empty($redirect_uri)) {
            $this->logger->error('Missing redirect URI in authorization request.');
            return $this->createHtmlErrorResponse(
                $this->l->t('Authorization request is missing a redirect URI.'),
                Http::STATUS_BAD_REQUEST
            );
        }

        // Set default scope if scope is not set at all
        if (!isset($scope)) {
            $scope = Application::DEFAULT_SCOPE;
        }

        $clientOrResponse = $this->loadAuthorizationClient($client_id);
        if ($clientOrResponse instanceof Response) {
            return $clientOrResponse;
        }
        $client = $clientOrResponse;

        $redirectUriErrorResponse = $this->validateAuthorizationRedirectUri($client, $client_id, $redirect_uri);
        if ($redirectUriErrorResponse !== null) {
            return $redirectUriErrorResponse;
        }
        try {
            $resource = (new ResourcePolicyService($this->appConfig))->resolve($client, $resource);
        } catch (\InvalidArgumentException) {
            return $this->authorizationError($parameters, 'invalid_target', 'The requested resource is not approved.');
        }
        if (strlen($scope) > Application::MAX_SCOPE_LENGTH || !preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*$/D', $scope)) {
            return $this->authorizationError($parameters, 'invalid_scope', 'Invalid or oversized scope.');
        }
        $oidcRequested = in_array('openid', $this->splitScopes($scope), true);
        try {
            $requestedIdTokenClaims = $this->getRequestedClaims($claims, 'id_token');
            $requestedUserinfoClaims = $this->getRequestedClaims($claims, 'userinfo');
            ClaimPolicyService::validateAuthenticationRequests($requestedIdTokenClaims);
            ClaimPolicyService::validateAuthenticationRequests($requestedUserinfoClaims);
        } catch (\InvalidArgumentException) {
            return $this->authorizationError($parameters, 'invalid_request', 'Invalid claims parameter.');
        }
        $scope = ClaimPolicyService::expandScopes($scope, $requestedIdTokenClaims, $requestedUserinfoClaims);
        if (strlen($scope) > Application::MAX_SCOPE_LENGTH) {
            return $this->authorizationError($parameters, 'invalid_scope', 'Requested claim permissions exceed the scope limit.');
        }
        $scope = $this->scopeCeiling->filterByAllowedScopes($scope, $client->getAllowedScopes() ?? '');
        if ($scope === '' || ($oidcRequested && !in_array('openid', $this->splitScopes($scope), true))) {
            return $this->authorizationError($parameters, 'invalid_scope', 'No requested scopes are permitted.');
        }

        if (empty($response_type)) {
            $this->logger->notice('Missing response_type in request for client ' . $client_id . '.');
            return $this->createAuthorizationErrorRedirect(
                (string)$redirect_uri,
                'invalid_request',
                'Missing response_type',
                $state,
                $response_type,
                $response_mode
            );
        }

        // Check response type
        $responseTypeEntries = $this->parseResponseTypeEntries($response_type);
        $responseMode = $this->normalizeAuthorizationResponseMode($response_mode);
        $codeFlow = false;
        $implicitFlow = false;
        if (in_array('code', $responseTypeEntries)) {
            $codeFlow = true;
        }
        if (in_array('token', $responseTypeEntries) || in_array('id_token', $responseTypeEntries)) {
            $implicitFlow = true;
        }
        // PKCE validation (RFC 7636)
        if (!empty($code_challenge)) {
            // Validate code_challenge format: 43-128 characters, unreserved chars only
            if (!preg_match('/^[A-Za-z0-9._~-]{43,128}$/', $code_challenge)) {
                $this->logger->notice('Invalid code_challenge format for client ' . $client_id . '.');
                return $this->createAuthorizationErrorRedirect(
                    (string)$redirect_uri,
                    'invalid_request',
                    'Invalid code_challenge format',
                    $state,
                    $response_type,
                    $response_mode
                );
            }

            // RFC 7636 section 4.3: an omitted method means plain.
            if (empty($code_challenge_method)) {
                $code_challenge_method = 'plain';
            }

            // Validate code_challenge_method: only S256 and plain are allowed
            if (!in_array($code_challenge_method, ['S256', 'plain'])) {
                $this->logger->notice('Unsupported code_challenge_method for client ' . $client_id . ': ' . $code_challenge_method);
                return $this->createAuthorizationErrorRedirect(
                    (string)$redirect_uri,
                    'invalid_request',
                    'Unsupported code_challenge_method',
                    $state,
                    $response_type,
                    $response_mode
                );
            }

            $this->logger->debug('PKCE challenge received for client ' . $client_id . ' using method ' . $code_challenge_method);
        }

        if (empty($code_challenge) && $code_challenge_method !== null) {
            return $this->createAuthorizationErrorRedirect((string)$redirect_uri, 'invalid_request',
                'code_challenge_method requires code_challenge.', $state, $response_type, $response_mode);
        }
        if ($max_age !== null && (!$this->isNonNegativeIntegerLike($max_age)
            || strlen((string)$max_age) > 10)) {
            return $this->createAuthorizationErrorRedirect((string)$redirect_uri, 'invalid_request',
                'Invalid max_age parameter.', $state, $response_type, $response_mode);
        }
        if ($nonce !== null && (mb_strlen($nonce, 'UTF-8') > 256 || !mb_check_encoding($nonce, 'UTF-8'))) {
            return $this->createAuthorizationErrorRedirect((string)$redirect_uri, 'invalid_request',
                'The nonce must be valid UTF-8 and at most 256 characters.', $state, $response_type, $response_mode);
        }
        $prompts = is_string($prompt) ? preg_split('/ +/', trim($prompt), -1, PREG_SPLIT_NO_EMPTY) : [];
        if (array_diff($prompts, ['none', 'login', 'consent', 'select_account']) !== []
            || (in_array('none', $prompts, true) && count($prompts) !== 1)) {
            return $this->createAuthorizationErrorRedirect((string)$redirect_uri, 'invalid_request',
                'Invalid prompt parameter.', $state, $response_type, $response_mode);
        }
        // RFC 9700 requires PKCE for public clients. Require the strongest
        // supported method so a public code flow cannot be downgraded by
        // omitting the challenge (or selecting the non-hashing plain method).
        if ($codeFlow && $client->getType() === 'public'
            && (empty($code_challenge) || $code_challenge_method !== 'S256')) {
            return $this->createAuthorizationErrorRedirect(
                (string)$redirect_uri,
                'invalid_request',
                'Public clients must use PKCE with S256.',
                $state,
                $response_type,
                $response_mode
            );
        }
        if (!$this->isSupportedAuthorizationResponseMode($responseMode, $responseTypeEntries)) {
            $this->logger->notice('Unsupported response_mode in request for client ' . $client_id . '.');
            return $this->createAuthorizationErrorRedirect(
                (string)$redirect_uri,
                'unsupported_response_mode',
                'Unsupported response_mode',
                $state,
                $response_type
            );
        }
        if (in_array('id_token', $responseTypeEntries) && ($nonce === null || $nonce === '')) {
            $this->logger->notice('Missing nonce in request for client ' . $client_id . '.');
            return $this->createAuthorizationErrorRedirect(
                (string)$redirect_uri,
                'invalid_request',
                'Missing nonce',
                $state,
                $response_type,
                $response_mode
            );
        }
        if (in_array('token', $responseTypeEntries) && !in_array('id_token', $responseTypeEntries)) {
            $this->logger->notice('Missing id_token in response_type of request for client ' . $client_id . '.');
            return $this->createAuthorizationErrorRedirect(
                (string)$redirect_uri,
                'unsupported_response_type',
                'Unsupported response_type',
                $state,
                $response_type,
                $response_mode
            );
        }

        if (array_diff($responseTypeEntries, ['code', 'id_token', 'token']) !== []
            || count(array_unique($responseTypeEntries)) !== count($responseTypeEntries)) {
            return $this->createAuthorizationErrorRedirect((string)$redirect_uri, 'unsupported_response_type',
                'Unsupported response_type', $state, $response_type, $response_mode);
        }

        if (in_array('id_token', $responseTypeEntries, true) && !$oidcRequested) {
            return $this->createAuthorizationErrorRedirect((string)$redirect_uri, 'invalid_scope',
                'The openid scope is required for an ID token.', $state, $response_type, $response_mode);
        }
        if (!$client->supportsResponseType($response_type)
            || ($codeFlow && !$client->allowsGrantType('authorization_code'))
            || ($implicitFlow && !$client->allowsGrantType('implicit'))) {
            return $this->createAuthorizationErrorRedirect((string)$redirect_uri, 'unauthorized_client',
                'The client is not registered for this response type.', $state, $response_type, $response_mode);
        }
        $allowedResponseTypeEntries = explode(' ', strtolower(trim($client->getFlowType())), 3);
        $isImplicitFlowAllowed = false;
        if (in_array('id_token', $allowedResponseTypeEntries)) {
            $isImplicitFlowAllowed = true;
        }
        if (($implicitFlow && !$isImplicitFlowAllowed) || ($codeFlow && !in_array('code', $allowedResponseTypeEntries, true)) || (!$codeFlow && !$implicitFlow)) {
            $this->logger->notice('Not allowed response_type in request for client ' . $client_id . '. Please check the configuration for not allowed flow types.');
            return $this->createAuthorizationErrorRedirect(
                (string)$redirect_uri,
                'unsupported_response_type',
                'Unsupported response_type',
                $state,
                $response_type,
                $response_mode
            );
        }

        if (!$this->userSession->isLoggedIn()) {
            if ($this->promptContains($prompt, 'none')) {
                $this->logger->debug('prompt=none requested without authenticated user for client ' . $client_id . '. Returning login_required.');
                return $this->createAuthorizationErrorRedirect(
                    (string)$redirect_uri,
                    'login_required',
                    'User is not logged in.',
                    $state,
                    $response_type,
                    $response_mode
                );
            }

            return $this->redirectToLoginAfterOidcAuthentication(
                $client_id,
                $state,
                $response_type,
                $redirect_uri,
                $scope,
                $nonce,
                $resource,
                $code_challenge,
                $code_challenge_method,
                $prompt,
                $max_age,
                $response_mode,
                $claims,
                'Not authenticated yet for client ' . $client_id . '. Redirect to login.',
                'not_authenticated'
            );
        }

        // Only login-event evidence establishes auth_time; continuations merely read it.
        $authTime = $this->getOidcAuthenticationTime();
        $freshLogin = $freshLogin && $authTime > 0;

        if (!$freshLogin && $this->promptContains($prompt, 'select_account')) {
            // Nextcloud's login form allows selecting another account. Do not
            // silently reuse the current user for select_account.
            return $this->forceOidcReauthentication(
                $client_id, $state, $response_type, $redirect_uri, $scope, $nonce, $resource,
                $code_challenge, $code_challenge_method, $prompt, $max_age, $response_mode, $claims,
                'Redirect to login for account selection.', 'select_account'
            );
        }

        if (!$freshLogin && $this->promptContains($prompt, 'login')) {
            $this->logger->debug('prompt=login requested for client ' . $client_id . '. Forcing reauthentication without RP logout.');
            return $this->forceOidcReauthentication(
                $client_id,
                $state,
                $response_type,
                $redirect_uri,
                $scope,
                $nonce,
                $resource,
                $code_challenge,
                $code_challenge_method,
                $prompt,
                $max_age,
                $response_mode,
                $claims,
                'Redirect to login for prompt=login reauthentication for client ' . $client_id . '.',
                'prompt_login'
            );
        }

        if ($this->maxAgeExceeded($max_age, $authTime)
            && !($freshLogin && $max_age !== null && (int)$max_age === 0)) {
            if ($this->promptContains($prompt, 'none')) {
                $this->logger->debug('prompt=none requested but max_age is exceeded for client ' . $client_id . '. Returning login_required.');
                return $this->createAuthorizationErrorRedirect(
                    (string)$redirect_uri,
                    'login_required',
                    'User authentication is too old.',
                    $state,
                    $response_type,
                    $response_mode
                );
            }

            $this->logger->debug('max_age is exceeded for client ' . $client_id . '. Forcing reauthentication without RP logout.');
            return $this->forceOidcReauthentication(
                $client_id,
                $state,
                $response_type,
                $redirect_uri,
                $scope,
                $nonce,
                $resource,
                $code_challenge,
                $code_challenge_method,
                $prompt,
                $max_age,
                $response_mode,
                $claims,
                'Redirect to login for max_age reauthentication for client ' . $client_id . '.',
                'max_age'
            );
        }

        $reauthenticatedUser = $this->userSession->getUser();
        if ($reauthenticatedUser === null || !$reauthenticatedUser->isEnabled()) {
            return $this->authorizationError($parameters, 'access_denied', 'The resource owner is no longer available.');
        }
        $this->backChannelLogoutService->resumeAfterReauthentication($reauthenticatedUser->getUID());

        // Check if user is in allowed groups for client
        $clientGroups = $this->groupMapper->getGroupsByClientId($client->getId());
        $userGroups = $this->groupManager->getUserGroups($this->userSession->getUser());

        $groupFound = false;
        if (count($clientGroups) < 1) { $groupFound = true; }
        foreach ($clientGroups as $clientGroup) {
            foreach ($userGroups as $userGroup) {
                if ($clientGroup->getGroupId() === $userGroup->getGID()) {
                    $groupFound = true;
                    break;
                }
            }
        }
        if (!$groupFound) {
            $params = [
                'message' => $this->l->t('The user is not a member of the groups defined for the client. You are not allowed to retrieve a login token.'),
            ];
            $this->logger->notice('User ' . $this->userSession->getUser()->getUID() . ' is not accepted for client ' . $client_id . ' due to missing group assignment.');
            return new TemplateResponse('core', '403', $params, TemplateResponse::RENDER_AS_ERROR, Http::STATUS_FORBIDDEN);
        }

        $uid = $this->userSession->getUser()->getUID();
        if (!ClaimPolicyService::authenticationClaimsSatisfied($requestedIdTokenClaims, $uid)
            || !ClaimPolicyService::authenticationClaimsSatisfied($requestedUserinfoClaims, $uid)) {
            return $this->authorizationError($parameters, $this->promptContains($prompt, 'none') ? 'login_required' : 'access_denied',
                'The requested subject or essential authentication context cannot be satisfied.');
        }

        // Per-group scope ceiling. Applied before consent so the consent screen
        // only offers scopes the user may hold.
        $scope = $this->scopeCeiling->clamp($uid, $scope, $client_id);
        if ($scope === '' || ($oidcRequested && !in_array('openid', $this->splitScopes($scope), true))) {
            return $this->authorizationError($parameters, 'invalid_scope', 'No requested scopes are permitted.');
        }

        // Check if user consent/settings are allowed by administrator
        $allowUserSettings = $this->appConfig->getAppValueString(
            Application::APP_CONFIG_ALLOW_USER_SETTINGS,
            Application::DEFAULT_ALLOW_USER_SETTINGS
        );

        if ($allowUserSettings === 'no' && !$client->isDcr()) {
            // Administrator has disabled user consent - auto-grant all scopes
            $this->logger->debug('User consent disabled by admin for user ' . $uid . ' and client ' . $client_id . ' - auto-granting all scopes');

            // Check if consent record exists
            $existingConsent = $this->userConsentMapper->findByUserAndClient($uid, $client->getId());

            // Create or update consent record for display on personal settings page
            if ($existingConsent === null) {
                $consent = new UserConsent();
                $consent->setUserId($uid);
                $consent->setClientId($client->getId());
                $consent->setScopesGranted($scope);
                $consent->setScopesRequested($scope);
                $consent->setCreatedAt($this->time->getTime());
                $consent->setUpdatedAt($this->time->getTime());
                $consent->setExpiresAt(null);
                $this->userConsentMapper->createOrUpdate($consent);
                $this->logger->debug('Auto-created consent record for user ' . $uid . ' and client ' . $client_id);
            } elseif ($existingConsent->getScopesGranted() !== $scope) {
                // Update consent if scopes changed
                $existingConsent->setScopesGranted($scope);
                $existingConsent->setScopesRequested($scope);
                $existingConsent->setUpdatedAt($this->time->getTime());
                $this->userConsentMapper->createOrUpdate($existingConsent);
                $this->logger->debug('Auto-updated consent record for user ' . $uid . ' and client ' . $client_id);
            }
            // Continue with authorization flow using all requested scopes
        } else {
            // User consent is enabled - check if consent is required
            $existingConsent = $this->userConsentMapper->findByUserAndClient($uid, $client->getId());

            $consentRequired = !$consentObtained && $this->promptContains($prompt, 'consent');
            if ($existingConsent === null) {
                $consentRequired = true;
            } elseif (array_diff($this->splitScopes($scope), $this->splitScopes(
                $existingConsent->getScopesRequested() ?? $existingConsent->getScopesGranted()
            )) !== []) {
                // Reordering/subsets and previously declined scopes do not
                // require another prompt. Newly requested scopes do.
                $consentRequired = true;
            } elseif ($existingConsent->getExpiresAt() !== null
                && $this->time->getTime() >= $existingConsent->getExpiresAt()) {
                $consentRequired = true;
            }

            if ($consentRequired) {
                if ($this->promptContains($prompt, 'none')) {
                    return $this->createAuthorizationErrorRedirect((string)$redirect_uri, 'consent_required',
                        'User consent is required.', $state, $response_type, $response_mode);
                }
                $consentParameters = $parameters;
                $consentParameters['scope'] = $scope;
                $consentParameters['resource'] = $resource;
                $id = (new ConsentRequestService($this->session, $this->time))->create(
                    $uid, $consentParameters, $client->getName(), $freshLogin
                );
                $this->session->close();
                $consentUrl = $this->urlGenerator->linkToRoute('oidc.Consent.show', ['t' => $id]);
                $this->logger->debug('Redirecting to consent page for user ' . $uid . ' and client ' . $client_id);
                return new RedirectResponse($consentUrl);
            }

            // If consent exists and is valid, use the scopes from consent
            // (user may have approved a subset of requested scopes)
            if ($existingConsent !== null) {
                $scope = implode(' ', array_values(array_intersect(
                    $this->splitScopes($scope), $this->splitScopes($existingConsent->getScopesGranted())
                )));
                if ($scope === '' || ($oidcRequested && !in_array('openid', $this->splitScopes($scope), true))) {
                    return $this->createAuthorizationErrorRedirect((string)$redirect_uri,
                        $this->promptContains($prompt, 'none') ? 'interaction_required' : 'access_denied',
                        'No requested scopes have been granted.', $state, $response_type, $response_mode);
                }
                $this->logger->debug('Using consented scopes for user ' . $uid . ' and client ' . $client_id . '.');
            }
        }

        if ($oidcRequested && !in_array('openid', $this->splitScopes($scope), true)) {
            return $this->authorizationError($parameters, 'invalid_scope', 'The openid scope is not permitted.');
        }
        $requestedIdTokenClaims = ClaimPolicyService::filterRequests($requestedIdTokenClaims, $scope);
        $requestedUserinfoClaims = ClaimPolicyService::filterRequests($requestedUserinfoClaims, $scope);
        $code = $this->random->generate(128, ISecureRandom::CHAR_UPPER.ISecureRandom::CHAR_LOWER.ISecureRandom::CHAR_DIGITS);
        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setUserId($uid);
        $accessToken->setHashedCode(hash('sha512', $code));
        $accessToken->setScope($scope);
        if ($resource === null) {
            $accessToken->setResource(null);
        } else {
            $accessToken->setResource($resource);
        }
        $accessToken->setIdTokenClaims($this->encodeRequestedClaims($requestedIdTokenClaims));
        $accessToken->setUserinfoClaims($this->encodeRequestedClaims($requestedUserinfoClaims));
        $accessToken->setCreated($this->time->getTime());
        $accessToken->setAuthTime($authTime);
        $accessToken->setRefreshed($this->time->getTime());
        if ($nonce === null || $nonce === '') {
            $nonce = '';
        } else {
            $nonce = (string)$nonce; // Validated above; the nonce must be echoed unchanged.
        }
        $accessToken->setNonce($nonce);

        // Store PKCE challenge if provided
        if (!empty($code_challenge)) {
            $accessToken->setCodeChallenge(substr($code_challenge, 0, 128));
            $accessToken->setCodeChallengeMethod(substr($code_challenge_method, 0, 16));
        }

        try {
            $accessToken->setAccessToken($this->jwtGenerator->generateAccessToken($accessToken, $client, $this->request->getServerProtocol(), $this->request->getServerHost()));
            $newClientSession = !$this->backChannelLogoutService->hasCurrentClientSession($client);
            $accessToken->setSid($this->backChannelLogoutService->registerClientSession($client));
            if ($newClientSession && $this->sessionManagementService->isSupported()) {
                // OpenID Connect Session Management recommends changing OP User
                // Agent state when the authentication status of participating
                // clients changes. Rotate only for a newly participating RP,
                // not for every authorization request of an existing RP.
                $this->sessionManagementService->resetBrowserState();
            }
            $accessToken = $this->accessTokenMapper->insert($accessToken);
            if (in_array('code', $responseTypeEntries)) {
                $this->authorizationCodeMapper->createForAccessToken(
                    $accessToken->getId(),
                    $code,
                    $this->time->getTime(),
                    (string)$redirect_uri
                );
            }
        } catch (JwtCreationErrorException $e) {
            $params = [
                'message' => $this->l->t('A failure during JWT creation occurred. Please inform the administrator of your client.'),
            ];
            $this->logger->notice('Client ' . $client_id . ' is not authorized to connect, due to failure during JWT creation.');
            return $this->createHtmlErrorResponse(
                $params['message'],
                Http::STATUS_INTERNAL_SERVER_ERROR
            );
        }

        $expireTime = $this->appConfig->getAppValueString(Application::APP_CONFIG_DEFAULT_EXPIRE_TIME, Application::DEFAULT_EXPIRE_TIME);

        $responseParams = [];
        if ($state !== null) {
            $responseParams['state'] = $state;
        }
        if ($this->sessionManagementService->isSupported()) {
            try {
                // Session Management is defined for browser origins. Preserve
                // compatibility with native/custom-scheme redirect URIs by only
                // returning session_state when the redirect has an HTTP(S) origin.
                $responseParams['session_state'] = $this->sessionManagementService->generateSessionState($client_id, (string)$redirect_uri);
            } catch (\InvalidArgumentException $e) {
                $this->logger->debug('No OIDC session_state generated for redirect URI without an HTTP(S) origin.');
            }
        }
        if (in_array('code', $responseTypeEntries)) {
            $responseParams['code'] = $code;
        }
        if (in_array('token', $responseTypeEntries)) {
            $responseParams['access_token'] = $accessToken->getAccessToken();
            $responseParams['token_type'] = 'Bearer';
            $responseParams['expires_in'] = $expireTime;
            $responseParams['scope'] = $scope;
        }
        if (in_array('id_token', $responseTypeEntries)) {
            $jwt = $this->jwtGenerator->generateIdToken(
                $accessToken,
                $client,
                $this->request->getServerProtocol(),
                $this->request->getServerHost(),
                in_array('token', $responseTypeEntries),
                !$codeFlow,
                in_array('code', $responseTypeEntries) ? $code : null
            );
            $responseParams['id_token'] = $jwt;
        }

        $responseParams['iss'] = $this->authorizationIssuer();

        $this->session->close(); // Close session to prevent session locking issues during redirect

        if ($responseMode === 'form_post') {
            $this->logger->debug('Send form_post response for client ' . $client_id . '.');
            $response = new FormPostResponse((string)$redirect_uri, $responseParams);
            $this->sessionManagementService->applyBrowserStateCookie($response);
            return $response;
        }

        $url = $this->buildAuthorizationResponseRedirectUri(
            (string)$redirect_uri,
            $responseParams,
            $this->authorizationResponseUsesFragment($responseTypeEntries, $responseMode)
        );

        $this->logger->debug('Send redirect response for client ' . $client_id . '.');

        $response = new RedirectResponse($url);
        $this->sessionManagementService->applyBrowserStateCookie($response);
        return $response;
    }

    private function rejectUnsupportedRequestParameters(
        mixed $clientId,
        mixed $redirectUri,
        mixed $state,
        mixed $responseType,
        mixed $responseMode,
        mixed $requestObject,
        mixed $requestUri
    ): ?Response {

        if (
            !$this->hasNonEmptyRequestParameter($requestObject)
            && !$this->hasNonEmptyRequestParameter($requestUri)
        ) {
            return null;
        }

        $errorState = $state;
        if (!$this->hasNonEmptyRequestParameter($errorState) && $this->hasNonEmptyRequestParameter($requestObject)) {
            $errorState = $this->extractStateFromUnsignedRequestObject($requestObject) ?? $errorState;
        }
        if (!$this->hasNonEmptyRequestParameter($responseMode) && $this->hasNonEmptyRequestParameter($requestObject)) {
            $responseMode = $this->extractResponseModeFromUnsignedRequestObject($requestObject) ?? $responseMode;
        }

        if (!$this->hasNonEmptyRequestParameter($redirectUri)) {
            $this->logger->notice('Unsupported request parameter received without a redirect URI.');
            return $this->createHtmlErrorResponse(
                $this->l->t('Authorization request is missing a redirect URI.'),
                Http::STATUS_BAD_REQUEST
            );
        }

        $clientOrResponse = $this->loadAuthorizationClient($clientId);
        if ($clientOrResponse instanceof Response) {
            return $clientOrResponse;
        }

        $redirectUriErrorResponse = $this->validateAuthorizationRedirectUri(
            $clientOrResponse,
            $clientId,
            $redirectUri
        );
        if ($redirectUriErrorResponse !== null) {
            return $redirectUriErrorResponse;
        }

        if ($this->hasNonEmptyRequestParameter($requestObject)) {
            $this->logger->notice('Request object parameter is not supported for client ' . $clientId . '.');
            return $this->createAuthorizationErrorRedirect(
                (string)$redirectUri,
                'request_not_supported',
                'Request object parameter is not supported.',
                $errorState,
                $responseType,
                $responseMode
            );
        }

        $this->logger->notice('Request URI parameter is not supported for client ' . $clientId . '.');
        return $this->createAuthorizationErrorRedirect(
            (string)$redirectUri,
            'request_uri_not_supported',
            'Request URI parameter is not supported.',
            $errorState,
            $responseType,
            $responseMode
        );
    }

    private function loadAuthorizationClient(mixed $clientId): Client|Response
    {
        if (!is_string($clientId) || trim($clientId) === '') {
            $params = [
                'message' => $this->l->t('Your client is not authorized to connect. Please inform the administrator of your client.'),
            ];
            $this->logger->notice('Client ' . var_export($clientId, true) . ' is not authorized to connect.');
            return new TemplateResponse('core', '403', $params, TemplateResponse::RENDER_AS_ERROR, Http::STATUS_FORBIDDEN);
        }

        $this->clientMapper->cleanUp();

        try {
            $client = $this->clientMapper->getByIdentifier($clientId);
        } catch (ClientNotFoundException $e) {
            $params = [
                'message' => $this->l->t('Your client is not authorized to connect. Please inform the administrator of your client.'),
            ];
            $this->logger->notice('Client ' . $clientId . ' is not authorized to connect.');
            return new TemplateResponse('core', '403', $params, TemplateResponse::RENDER_AS_ERROR, Http::STATUS_FORBIDDEN);
        }

        if ($client === null) {
            $params = [
                'message' => $this->l->t('Your client is not authorized to connect. Please inform the administrator of your client.'),
            ];
            $this->logger->notice('Client ' . $clientId . ' is not authorized to connect.');
            return new TemplateResponse('core', '403', $params, TemplateResponse::RENDER_AS_ERROR, Http::STATUS_FORBIDDEN);
        }

        // The client must not be expired
        if ($client->isDcr() && $this->time->getTime() > ($client->getIssuedAt() + (int)$this->appConfig->getAppValueString(Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME, Application::DEFAULT_CLIENT_EXPIRE_TIME))) {
            $this->logger->warning('Client expired. Client id was ' . $clientId . '.');
            $params = [
                'message' => $this->l->t('Your client is expired. Please inform the administrator of your client.'),
            ];
            return $this->createHtmlErrorResponse($params['message'], Http::STATUS_BAD_REQUEST);
        }

        return $client;
    }

    private function validateAuthorizationRedirectUri(
        Client $client,
        mixed $clientId,
        mixed $redirectUri
    ): ?TemplateResponse {
        if (!is_string($redirectUri) || trim($redirectUri) === '') {
            $params = [
                'message' => $this->l->t('The received redirect URI is not accepted to connect. Please inform the administrator of your client.'),
            ];
            $this->logger->notice('Redirect URI is missing or invalid for client ' . $clientId . '.');
            return new TemplateResponse('core', '403', $params, TemplateResponse::RENDER_AS_ERROR, Http::STATUS_FORBIDDEN);
        }

        // Check if redirect URI is configured for client
        $redirectUris = $this->redirectUriMapper->getByClientId($client->getId());
        if ($redirectUris === []) {
            // Clients registered without a redirect URI never take part in redirect-based flows.
            $this->logger->notice('Client ' . $clientId . ' has no registered redirect URI; redirect-based flows are not allowed.');
            return new TemplateResponse('core', '403', [
                'message' => $this->l->t('This client is not allowed to use redirect-based flows. Please inform the administrator of your client.'),
            ], TemplateResponse::RENDER_AS_ERROR, Http::STATUS_FORBIDDEN);
        }
        foreach ($redirectUris as $registeredRedirectUri) {
            try {
                $this->redirectUriService->isValidRedirectUri($registeredRedirectUri->getRedirectUri(), true, !$client->isDcr());
            } catch (RedirectUriValidationException $e) {
                $this->logger->warning('Stored redirect URI requires administrative review.', [
                    'client_id' => $client->getId(), 'redirect_uri_id' => $registeredRedirectUri->getId(),
                ]);
                continue;
            }
            if ($this->redirectUriService->matchRedirectUri($redirectUri, $registeredRedirectUri->getRedirectUri(),
                $client->isNativeApplication())) {
                return null;
            }
        }

        $params = [
            'message' => $this->l->t('The received redirect URI is not accepted to connect. Please inform the administrator of your client.'),
        ];
        $this->logger->notice('Redirect URI is not accepted for client ' . $clientId . '.');
        return new TemplateResponse('core', '403', $params, TemplateResponse::RENDER_AS_ERROR, Http::STATUS_FORBIDDEN);
    }

    private function hasNonEmptyRequestParameter(mixed $value): bool
    {
        if (is_string($value)) {
            return trim($value) !== '';
        }

        return !empty($value);
    }

    /**
     * Build a core error page while keeping the template name separate from
     * the HTTP status. Numeric status codes are not core template names.
     */
    private function createHtmlErrorResponse(string $message, int $status): TemplateResponse
    {
        return new TemplateResponse(
            'core',
            'error',
            [
                'errors' => [
                    [
                        'error' => $message,
                    ],
                ],
            ],
            TemplateResponse::RENDER_AS_ERROR,
            $status
        );
    }

    private function redirectToLoginAfterOidcAuthentication(
        mixed $clientId,
        mixed $state,
        mixed $responseType,
        mixed $redirectUri,
        mixed $scope,
        mixed $nonce,
        mixed $resource,
        mixed $codeChallenge,
        mixed $codeChallengeMethod,
        mixed $prompt,
        mixed $maxAge,
        mixed $responseMode,
        mixed $claims,
        string $logMessage,
        string $reason
    ): Response {
        try {
            $id = $this->transactions->create([
                'client_id' => $clientId,
                'state' => $state,
                'response_type' => $responseType,
                'redirect_uri' => $redirectUri,
                'scope' => $scope,
                'nonce' => $nonce,
                'resource' => $resource,
                'code_challenge' => $codeChallenge,
                'code_challenge_method' => $codeChallengeMethod,
                'prompt' => $prompt,
                'max_age' => $maxAge,
                'response_mode' => $responseMode,
                'claims' => $claims,
            ], $reason);
        } catch (\OCA\OIDCIdentityProvider\Exceptions\AuthorizationRequestLimitException) {
            $response = $this->createHtmlErrorResponse($this->l->t('Too many authorization requests. Please try again later.'), Http::STATUS_TOO_MANY_REQUESTS);
            $response->addHeader('Retry-After', '60');
            return $response;
        }
        $afterLoginRedirectUrl = $this->urlGenerator->linkToRoute('oidc.AuthorizationResume.resume', ['t' => $id]);

        $loginUrl = $this->urlGenerator->linkToRoute(
            'core.login.showLoginForm',
            [
                'redirect_url' => $afterLoginRedirectUrl
            ]
        );

        $this->session->close(); // Close session to prevent session locking issues during redirect

        $this->logger->debug($logMessage);

        return new RedirectResponse($loginUrl);
    }

    /**
     * @return array<string, null|array<string, mixed>>
     */
    private function getRequestedClaims(mixed $claims, string $section): array
    {
        if (!$this->hasNonEmptyRequestParameter($claims)) {
            return [];
        }

        if (!is_string($claims)) {
            throw new \InvalidArgumentException('claims must be a JSON object string');
        }

        $decodedClaims = json_decode($claims);
        if (json_last_error() !== JSON_ERROR_NONE || !($decodedClaims instanceof \stdClass)) {
            throw new \InvalidArgumentException('claims must be valid JSON object');
        }

        if (!property_exists($decodedClaims, $section)) {
            return [];
        }

        $sectionClaims = $decodedClaims->{$section};
        if (!($sectionClaims instanceof \stdClass)) {
            throw new \InvalidArgumentException($section . ' must be a JSON object');
        }

        $requestedClaims = [];
        foreach (get_object_vars($sectionClaims) as $claimName => $claimRequest) {
            if ($claimName === '') {
                throw new \InvalidArgumentException($section . ' contains an empty claim name');
            }

            if ($claimRequest !== null && !($claimRequest instanceof \stdClass)) {
                throw new \InvalidArgumentException($section . '.' . $claimName . ' must be null or a JSON object');
            }

            if ($claimRequest instanceof \stdClass) {
                $claimRequest = json_decode(json_encode($claimRequest) ?: '{}', true);
                if (!is_array($claimRequest)) {
                    throw new \InvalidArgumentException($section . '.' . $claimName . ' must be null or a JSON object');
                }

                if (array_key_exists('essential', $claimRequest) && !is_bool($claimRequest['essential'])) {
                    throw new \InvalidArgumentException($section . '.' . $claimName . '.essential must be a boolean');
                }

                if (array_key_exists('values', $claimRequest) && (!is_array($claimRequest['values']) || !array_is_list($claimRequest['values']))) {
                    throw new \InvalidArgumentException($section . '.' . $claimName . '.values must be a JSON array');
                }
                if (array_key_exists('value', $claimRequest) && array_key_exists('values', $claimRequest)) {
                    throw new \InvalidArgumentException('Use value or values, not both');
                }
            }

            $requestedClaims[$claimName] = $claimRequest;
        }

        return $requestedClaims;
    }

    /**
     * @param array<string, null|array<string, mixed>> $claimRequests
     */
    private function encodeRequestedClaims(array $claimRequests): string
    {
        if ($claimRequests === []) {
            return '';
        }

        return json_encode($claimRequests) ?: '';
    }

    private function promptContains(mixed $prompt, string $expectedPrompt): bool
    {
        if (!is_string($prompt) || trim($prompt) === '') {
            return false;
        }

        $promptEntries = array_filter(array_map('trim', explode(' ', $prompt)));
        return in_array($expectedPrompt, $promptEntries, true);
    }

    public function hasFreshAuthenticationSince(int $timestamp): bool {
        return $this->authenticationTime->authenticatedSince($timestamp);
    }

    private function getOidcAuthenticationTime(): int {
        // A continuation or consent POST must never fabricate a login timestamp.
        return $this->authenticationTime->getAuthenticationTime() ?? 0;
    }

    private function maxAgeExceeded(mixed $maxAge, int $authTime): bool {
        if (!$this->isNonNegativeIntegerLike($maxAge)) {
            return false;
        }
        if ($authTime <= 0) {
            return true;
        }
        // OIDC Core: max_age=0 is equivalent to prompt=login.
        return (int)$maxAge === 0 || $this->time->getTime() - $authTime > (int)$maxAge;
    }

    private function isPositiveIntegerLike(mixed $value): bool
    {
        return $this->isNonNegativeIntegerLike($value) && (int)$value > 0;
    }

    private function isNonNegativeIntegerLike(mixed $value): bool
    {
        if (is_int($value)) {
            return $value >= 0;
        }

        if (!is_string($value)) {
            return false;
        }

        $value = trim($value);
        return $value !== '' && ctype_digit($value);
    }

    /**
     * @return list<string>
     */
    private function parseResponseTypeEntries(mixed $responseType): array
    {
        if (!is_string($responseType)) {
            return [];
        }

        $responseType = trim($responseType);
        if ($responseType === '') {
            return [];
        }

        return array_values(array_filter(preg_split('/\s+/', $responseType) ?: []));
    }

    private function normalizeAuthorizationResponseMode(mixed $responseMode): ?string
    {
        if (!is_string($responseMode)) {
            return null;
        }

        $responseMode = strtolower(trim($responseMode));
        if ($responseMode === '' || $responseMode === 'default') {
            return null;
        }

        return $responseMode;
    }

    /**
     * @param list<string> $responseTypeEntries
     */
    private function authorizationResponseUsesFragment(array $responseTypeEntries, ?string $responseMode = null): bool
    {
        if ($responseMode === 'fragment') {
            return true;
        }

        if ($responseMode === 'query') {
            return in_array('id_token', $responseTypeEntries, true) || in_array('token', $responseTypeEntries, true);
        }

        if ($responseMode === 'form_post') {
            return false;
        }

        return in_array('id_token', $responseTypeEntries, true) || in_array('token', $responseTypeEntries, true);
    }

    /**
     * @param list<string> $responseTypeEntries
     */
    private function isSupportedAuthorizationResponseMode(?string $responseMode, array $responseTypeEntries): bool
    {
        if ($responseMode === null) {
            return true;
        }

        if ($responseMode === 'fragment') {
            return true;
        }

        if ($responseMode === 'form_post') {
            return true;
        }

        if ($responseMode !== 'query') {
            return false;
        }

        return !in_array('id_token', $responseTypeEntries, true) && !in_array('token', $responseTypeEntries, true);
    }

    /**
     * @param array<string, mixed> $params
     */
    private function buildAuthorizationResponseRedirectUri(string $redirectUri, array $params, bool $useFragment): string
    {
        $encodedParams = [];
        foreach ($params as $key => $value) {
            if ($value === null) {
                continue;
            }
            $encodedParams[$key] = (string)$value;
        }

        $query = http_build_query($encodedParams, '', '&', PHP_QUERY_RFC3986);
        if ($query === '') {
            return $redirectUri;
        }

        if ($useFragment) {
            $separator = str_contains($redirectUri, '#') ? '&' : '#';
            if (str_ends_with($redirectUri, '#') || str_ends_with($redirectUri, '&')) {
                $separator = '';
            }
            return $redirectUri . $separator . $query;
        }

        $separator = str_contains($redirectUri, '?') ? '&' : '?';
        if (str_ends_with($redirectUri, '?') || str_ends_with($redirectUri, '&')) {
            $separator = '';
        }
        return $redirectUri . $separator . $query;
    }

    private function extractStateFromUnsignedRequestObject(mixed $requestObject): ?string
    {
        return $this->extractStringClaimFromUnsignedRequestObject($requestObject, 'state');
    }

    private function extractResponseModeFromUnsignedRequestObject(mixed $requestObject): ?string
    {
        return $this->extractStringClaimFromUnsignedRequestObject($requestObject, 'response_mode');
    }

    private function extractStringClaimFromUnsignedRequestObject(mixed $requestObject, string $claimName): ?string
    {
        if (!is_string($requestObject)) {
            return null;
        }

        $parts = explode('.', $requestObject);
        if (count($parts) < 2) {
            return null;
        }

        $payload = $this->base64UrlDecode($parts[1]);
        if ($payload === null) {
            return null;
        }

        $claims = json_decode($payload, true);
        if (!is_array($claims) || !isset($claims[$claimName]) || !is_string($claims[$claimName])) {
            return null;
        }

        $claimValue = trim($claims[$claimName]);
        return $claimValue === '' ? null : $claimValue;
    }

    private function base64UrlDecode(string $value): ?string
    {
        $padding = strlen($value) % 4;
        if ($padding !== 0) {
            $value .= str_repeat('=', 4 - $padding);
        }

        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        return is_string($decoded) ? $decoded : null;
    }

    /** @return list<string> */
    private function splitScopes(string $scopes): array {
        return array_values(array_unique(preg_split('/ +/', trim($scopes), -1, PREG_SPLIT_NO_EMPTY) ?: []));
    }

    private function authorizationIssuer(): string {
        return $this->request->getServerProtocol() . '://' . $this->request->getServerHost()
            . $this->urlGenerator->getWebroot();
    }

    /** @param array<string, mixed> $parameters */
    public function authorizationError(array $parameters, string $error, string $description): Response {
        $clientId = $parameters['client_id'] ?? null;
        $client = $this->loadAuthorizationClient($clientId);
        if ($client instanceof Response) {
            return $client;
        }
        $redirectUri = $parameters['redirect_uri'] ?? null;
        $redirectError = $this->validateAuthorizationRedirectUri($client, $clientId, $redirectUri);
        if ($redirectError !== null) {
            return $redirectError;
        }
        $this->authorizationClientId = $clientId;
        return $this->createAuthorizationErrorRedirect((string)$redirectUri, $error, $description,
            $parameters['state'] ?? null, $parameters['response_type'] ?? null, $parameters['response_mode'] ?? null);
    }

    private function createAuthorizationErrorRedirect(
        string $redirectUri,
        string $error,
        string $errorDescription,
        mixed $state,
        mixed $responseType = null,
        mixed $responseMode = null
    ): Response {
        $params = [
            'error' => $error,
            'error_description' => $errorDescription,
        ];
        if ($state !== null) {
            $params['state'] = (string)$state;
        }

        $params['iss'] = $this->authorizationIssuer();

        // OIDC Session Management says an Authentication Error Response SHOULD
        // carry session_state as well. Add it whenever the OP is HTTPS and the
        // request identifies a client with a browser redirect origin.
        if ($this->sessionManagementService->isSupported()) {
            $clientId = $this->authorizationClientId ?? trim((string)$this->request->getParam('client_id', ''));
            if ($clientId !== '') {
                try {
                    $params['session_state'] = $this->sessionManagementService->generateSessionState($clientId, $redirectUri);
                } catch (\InvalidArgumentException $e) {
                    $this->logger->debug('No OIDC session_state generated for Authentication Error Response without an HTTP(S) origin.');
                }
            }
        }

        $responseTypeEntries = $this->parseResponseTypeEntries($responseType);
        $normalizedResponseMode = $this->normalizeAuthorizationResponseMode($responseMode);

        if ($normalizedResponseMode === 'form_post') {
            $response = new FormPostResponse($redirectUri, $params);
            $this->sessionManagementService->applyBrowserStateCookie($response);
            return $response;
        }

        $response = new RedirectResponse($this->buildAuthorizationResponseRedirectUri(
            $redirectUri,
            $params,
            $this->authorizationResponseUsesFragment($responseTypeEntries, $normalizedResponseMode)
        ));
        $this->sessionManagementService->applyBrowserStateCookie($response);
        return $response;
    }
}
