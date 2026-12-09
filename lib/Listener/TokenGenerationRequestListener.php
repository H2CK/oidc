<?php

declare(strict_types=1);
/**
 * SPDX-FileCopyrightText: 2025 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\OIDCIdentityProvider\Listener;

use OCA\OIDCIdentityProvider\AppInfo\Application;
use OCA\OIDCIdentityProvider\Db\AccessToken;
use OCA\OIDCIdentityProvider\Db\AccessTokenMapper;
use OCA\OIDCIdentityProvider\Db\RefreshTokenMapper;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\GroupMapper;
use OCA\OIDCIdentityProvider\Event\TokenGenerationRequestEvent;
use OCA\OIDCIdentityProvider\Exceptions\ClientNotFoundException;
use OCA\OIDCIdentityProvider\Service\ScopeCeilingService;
use OCA\OIDCIdentityProvider\Util\JwtGenerator;
use OCP\AppFramework\Services\IAppConfig;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\EventDispatcher\Event;
use OCP\EventDispatcher\IEventListener;
use OCP\IGroupManager;
use OCP\IURLGenerator;
use OCP\IUserManager;
use OCP\Security\ISecureRandom;
use Psr\Log\LoggerInterface;

/**
 * @implements IEventListener<TokenGenerationRequestEvent|Event>
 */
class TokenGenerationRequestListener implements IEventListener {

    private const EXPECTED_AUDIENCE_REQUIRED_VERSION = '2.7.0';

    public function __construct(
        private LoggerInterface $logger,
        private ISecureRandom $random,
        private ITimeFactory $time,
        private IAppConfig $appConfig,
        private AccessTokenMapper $accessTokenMapper,
        private JwtGenerator $jwtGenerator,
        private ClientMapper $clientMapper,
        private IUrlGenerator $urlGenerator,
        private GroupMapper $groupMapper,
        private IGroupManager $groupManager,
        private IUserManager $userManager,
        private ScopeCeilingService $scopeCeiling,
        private RefreshTokenMapper $refreshTokenMapper,
    ) {
    }

    public function handle(Event $event): void {
        if (!$event instanceof TokenGenerationRequestEvent) {
            return;
        }

        if (!$event->hasExpectedAudienceArgument()) {
            $installedVersion = $this->appConfig->getAppValueString('installed_version', '0.0.0');
            if (version_compare($installedVersion, self::EXPECTED_AUDIENCE_REQUIRED_VERSION, '>=')) {
                $this->logger->warning(
                    'Rejected legacy TokenGenerationRequestEvent without an expected-audience argument.',
                    ['app_version' => $installedVersion]
                );
                return;
            }
            $this->logger->warning(
                'TokenGenerationRequestEvent without an expected-audience argument is deprecated and will be rejected starting with version '
                    . self::EXPECTED_AUDIENCE_REQUIRED_VERSION . '.',
                ['event' => TokenGenerationRequestEvent::class]
            );
        }

        $clientIdentifier = $event->getClientIdentifier();
        $userId = $event->getUserId();
        $resource = $event->getResource();
        $extraScopes = $event->getExtraScopes();
        $scopes = Application::DEFAULT_SCOPE;
        if ($extraScopes !== "") {
            $scopes .= " " . $extraScopes;
        }
        // Scope tokens are ASCII and must fit the persisted grant unchanged.
        if (strlen($scopes) > Application::MAX_SCOPE_LENGTH || preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*$/D', $scopes) !== 1) {
            $this->logger->warning('[TokenGenerationRequestListener] Invalid or oversized scope request');
            return;
        }

        $this->logger->debug('[TokenGenerationRequestListener] received token request event for user: ' . $userId . ' and client identifier: ' . $clientIdentifier);

        // get client from identifier
        try {
            $client = $this->clientMapper->getByIdentifier($clientIdentifier);
        } catch (ClientNotFoundException) {
            $this->logger->debug('[TokenGenerationRequestListener] Client ' . $clientIdentifier . ' not found');
            return;
        }
        // check client expiration
        if ($client->isDcr() && $this->time->getTime() > ($client->getIssuedAt() + (int)$this->appConfig->getAppValueString(Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME, Application::DEFAULT_CLIENT_EXPIRE_TIME))) {
            $this->logger->warning('[TokenGenerationRequestListener] Client ' . $client->getId() . ' has expired');
            return;
        }

        // Apply the same limits as the authorize endpoint: client group gate,
        // client allowed_scopes, then the per-group scope ceiling.
        if (!$this->isUserAllowedForClient($userId, $client->getId())) {
            $this->logger->notice('[TokenGenerationRequestListener] User ' . $userId . ' is not a member of the groups defined for client ' . $clientIdentifier);
            return;
        }
        $scopes = $this->scopeCeiling->narrow($userId, $scopes, $client->getAllowedScopes() ?? '', $clientIdentifier);
        if ($scopes === '') {
            $this->logger->notice('[TokenGenerationRequestListener] No scopes permitted for client ' . $clientIdentifier);
            return;
        }

        // getAbsoluteURL() rather than getBaseUrl(): the event is also dispatched
        // from occ and background workers, where there is no request and only
        // getAbsoluteURL() honours overwrite.cli.url (getBaseUrl() yields
        // http://localhost there, so `iss` would not match the instance).
        $instanceUrl = $this->urlGenerator->getAbsoluteURL('/');
        $protocol = parse_url($instanceUrl, PHP_URL_SCHEME);
        $host = parse_url($instanceUrl, PHP_URL_HOST);
        // Keep a non-default port: the HTTP endpoints issue with
        // IRequest::getServerHost(), which includes it, so dropping it here
        // gives event-minted tokens a different `iss` than every other token.
        $port = parse_url($instanceUrl, PHP_URL_PORT);
        if ($port !== null && $port !== false) {
            $host .= ':' . $port;
        }

        // generate a new access token for the client
        $expireTime = (int)$this->appConfig->getAppValueString(Application::APP_CONFIG_DEFAULT_EXPIRE_TIME, Application::DEFAULT_EXPIRE_TIME);
        $code = $this->random->generate(128, ISecureRandom::CHAR_UPPER . ISecureRandom::CHAR_LOWER . ISecureRandom::CHAR_DIGITS);
        $accessToken = new AccessToken();
        $accessToken->setClientId($client->getId());
        $accessToken->setEventGenerated(true);
        $accessToken->setUserId($userId);
        $accessToken->setHashedCode(hash('sha512', $code));
        $accessToken->setScope($scopes);
        $now = $this->time->getTime();
        $accessToken->setCreated($now);
        $accessToken->setRefreshed($now);
        $accessToken->setExpiresAt($now + $expireTime);
        $accessToken->setNonce('');

        if (!isset($resource) || trim($resource)==='') {
            // Try client-specific resource_url first (RFC 9728)
            $clientResourceUrl = $client->getResourceUrl();
            if (isset($clientResourceUrl) && trim($clientResourceUrl) !== '') {
                $resource = $clientResourceUrl;
            } else {
                // Fall back to client identifier as resource
                $resource = null;
            }
        }
        if ($resource !== null) {
            $resource = substr($resource, 0, 2000);
        }
        $audience = $resource ?? $clientIdentifier;
        if ($event->getExpectedAudience() !== null && $event->getExpectedAudience() !== $audience) {
            $this->logger->notice('[TokenGenerationRequestListener] Resolved audience does not match the event expectation');
            return;
        }
        if ($resource === null) {
            $accessToken->setResource('');
        } else {
            $accessToken->setResource($resource);
        }
        $accessToken->setAccessToken($this->jwtGenerator->generateAccessToken($accessToken, $client, $protocol, $host));
        $accessToken = $this->accessTokenMapper->insert($accessToken);

        $event->setAccessToken($accessToken->getAccessToken());
        $event->setAudience($audience);
        $event->setScope($scopes);
        $event->setResource($resource);
        $event->setExpiresIn($expireTime);
        if (in_array('openid', explode(' ', $scopes), true)) {
            $event->setIdToken($this->jwtGenerator->generateIdToken($accessToken, $client, $protocol, $host, false));
        }
        if ($client->allowsGrantType('refresh_token')) {
            $this->refreshTokenMapper->createForAccessToken($accessToken->getId(), $code, $now, $scopes);
            $event->setRefreshToken($code);
            $refreshExpireTime = $this->appConfig->getAppValueString(Application::APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME, Application::DEFAULT_REFRESH_EXPIRE_TIME);
            if ($refreshExpireTime !== 'never') {
                $event->setRefreshExpiresIn((int)$refreshExpireTime);
            }
        }
    }

    private function isUserAllowedForClient(string $userId, int $clientId): bool {
        $user = $this->userManager->get($userId);
        if ($user === null || !$user->isEnabled()) {
            return false;
        }
        $clientGroups = $this->groupMapper->getGroupsByClientId($clientId);
        if ($clientGroups === []) {
            return true;
        }
        $userGroupIds = $this->groupManager->getUserGroupIds($user);
        foreach ($clientGroups as $clientGroup) {
            if (in_array($clientGroup->getGroupId(), $userGroupIds, true)) {
                return true;
            }
        }
        return false;
    }
}
