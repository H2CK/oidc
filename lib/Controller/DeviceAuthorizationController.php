<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Timill
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\OIDCIdentityProvider\Controller;

use OCA\OIDCIdentityProvider\AppInfo\Application;
use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\DeviceCode;
use OCA\OIDCIdentityProvider\Db\DeviceCodeMapper;
use OCA\OIDCIdentityProvider\Db\UserConsent;
use OCA\OIDCIdentityProvider\Db\UserConsentMapper;
use OCA\OIDCIdentityProvider\Exceptions\ClientNotFoundException;
use OCA\OIDCIdentityProvider\Service\ScopeCeilingService;
use OCA\OIDCIdentityProvider\Service\AuthenticationTimeService;
use OCA\OIDCIdentityProvider\Service\ClientAuthorizationService;
use OCA\OIDCIdentityProvider\Util\FormUrlencodedParameterParser;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\AnonRateLimit;
use OCP\AppFramework\Http\Attribute\BruteForceProtection;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\Attribute\PublicPage;
use OCP\AppFramework\Http\Attribute\UseSession;
use OCP\AppFramework\Http\Attribute\UserRateLimit;
use OCP\AppFramework\Http\JSONResponse;
use OCP\AppFramework\Http\RedirectResponse;
use OCP\AppFramework\Http\Response;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\AppFramework\Services\IAppConfig;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IL10N;
use OCP\IRequest;
use OCP\IURLGenerator;
use OCP\IUserSession;
use OCP\Security\ISecureRandom;
use Psr\Log\LoggerInterface;

class DeviceAuthorizationController extends Controller {
	private const DEVICE_CODE_LIFETIME = 600;
	/** Consent lifetime matches ConsentController (90 days). */
	private const CONSENT_LIFETIME = 7776000;
	private const USER_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
	private const DEVICE_CODE_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';

	public function __construct(
		string $appName,
		IRequest $request,
		private ClientMapper $clientMapper,
		private DeviceCodeMapper $deviceCodeMapper,
		private UserConsentMapper $userConsentMapper,
		private IUserSession $userSession,
		private ClientAuthorizationService $clientAuthorizationService,
		private ISecureRandom $secureRandom,
		private ITimeFactory $time,
		private IURLGenerator $urlGenerator,
		private IL10N $l,
		private LoggerInterface $logger,
		private FormUrlencodedParameterParser $formUrlencodedParameterParser,
		private IAppConfig $appConfig,
		private ScopeCeilingService $scopeCeiling,
		private AuthenticationTimeService $authenticationTime,
	) {
		parent::__construct($appName, $request);
	}

	#[AnonRateLimit(limit: 30, period: 60)]
	#[BruteForceProtection(action: 'oidc_device_authorization')]
	#[NoAdminRequired]
	#[NoCSRFRequired]
	#[PublicPage]
	public function authorize(
		?string $client_id = null,
		?string $scope = null,
		?string $client_secret = null,
	): JSONResponse {
		if (!$this->isFormUrlencodedRequest()) {
			return $this->oauthError('invalid_request', 'Device authorization requests must use application/x-www-form-urlencoded.');
		}

		$parameters = $this->formUrlencodedParameterParser->readSelectedParameters([
			'client_id',
			'client_secret',
			'scope',
		]);
		if ($parameters === null) {
			return $this->oauthError('invalid_request', 'Could not parse the form body.');
		}
		foreach ($parameters as $name => $values) {
			if (count($values) > 1) {
				return $this->oauthError('invalid_request', 'Parameter ' . $name . ' must not occur more than once.');
			}
			$nonEmpty = array_values(array_filter($values, static fn (string $value): bool => $value !== ''));
			$parameters[$name] = $nonEmpty;
		}
		$client_id = $parameters['client_id'][0] ?? $client_id;
		$client_secret = $parameters['client_secret'][0] ?? $client_secret;
		$scope = $parameters['scope'][0] ?? $scope;

		$basicAuthenticationAttempted = $this->hasBasicAuthorizationHeader();
		if ($basicAuthenticationAttempted
			&& $this->appConfig->getAppValueBool(Application::APP_CONFIG_DISABLE_AUTH_CLIENT_SECRET_BASIC, false)) {
			return $this->invalidClient('client_secret_basic is disabled.', true);
		}
		$basicCredentials = $this->getBasicClientCredentials();
		if ($basicAuthenticationAttempted && $basicCredentials === null) {
			return $this->invalidClient('Malformed client credentials.', true);
		}
		if ($basicCredentials !== null
			&& ($parameters['client_secret'] !== [])) {
			return $this->oauthError('invalid_request', 'Use exactly one client authentication method.');
		}
		if ($basicCredentials !== null) {
			if ($client_id !== null && !hash_equals($basicCredentials[0], $client_id)) {
				return $this->invalidClient('Inconsistent client_id.', true);
			}
			[$client_id, $client_secret] = $basicCredentials;
		}

		$clientOrResponse = $this->authenticateClient($client_id, $client_secret, $basicAuthenticationAttempted);
		if ($clientOrResponse instanceof JSONResponse) {
			return $clientOrResponse;
		}
		$client = $clientOrResponse;
		if (!$client->allowsGrantType('urn:ietf:params:oauth:grant-type:device_code')) {
			return $this->oauthError('unauthorized_client', 'The client is not registered for the device grant.');
		}

		$scopeOrResponse = $this->normalizeScope($scope, $client);
		if ($scopeOrResponse instanceof JSONResponse) {
			return $scopeOrResponse;
		}

		$deviceCode = $this->secureRandom->generate(64, self::DEVICE_CODE_ALPHABET);
		$normalizedUserCode = $this->generateUniqueUserCode();
		$displayUserCode = substr($normalizedUserCode, 0, 4) . '-' . substr($normalizedUserCode, 4);
		$now = $this->time->getTime();

		$entity = new DeviceCode();
		$entity->setClientId($client->getId());
		$entity->setHashedDeviceCode(hash('sha512', $deviceCode));
		$entity->setHashedUserCode(hash('sha512', $normalizedUserCode));
		$entity->setScope($scopeOrResponse);
		$entity->setCreatedAt($now);
		$entity->setExpiresAt($now + self::DEVICE_CODE_LIFETIME);
		$entity->setIntervalSeconds(DeviceCodeMapper::INITIAL_INTERVAL_SECONDS);
		$entity->setLastPolledAt(0);
		$entity->setStatus(DeviceCode::STATUS_PENDING);
		$entity->setUserId(null);
		$entity->setConsumedAt(0);
		$this->deviceCodeMapper->insert($entity);

		$verificationUri = $this->urlGenerator->linkToRouteAbsolute('oidc.DeviceAuthorization.verify', []);
		$verificationUriComplete = $verificationUri . '?user_code=' . rawurlencode($displayUserCode);
		$inlineUserCode = $this->appConfig->getAppValueString(
			Application::APP_CONFIG_DEVICE_CODE_IN_VERIFICATION_URI,
			Application::DEFAULT_DEVICE_CODE_IN_VERIFICATION_URI,
		) === 'true';
		$response = new JSONResponse([
			'device_code' => $deviceCode,
			'user_code' => $displayUserCode,
			'verification_uri' => $inlineUserCode ? $verificationUriComplete : $verificationUri,
			'verification_uri_complete' => $verificationUriComplete,
			'expires_in' => self::DEVICE_CODE_LIFETIME,
			'interval' => DeviceCodeMapper::INITIAL_INTERVAL_SECONDS,
		]);
		$response->addHeader('Cache-Control', 'no-store');
		$response->addHeader('Pragma', 'no-cache');
		return $response;
	}

	#[NoCSRFRequired]
	#[PublicPage]
	#[UseSession]
	#[AnonRateLimit(limit: 30, period: 60)]
	#[UserRateLimit(limit: 30, period: 60)]
	#[BruteForceProtection(action: 'oidc_device_verification')]
	public function verify(?string $user_code = null): Response {
		$normalizedUserCode = DeviceCodeMapper::normalizeUserCode((string)$user_code);
		if ($user_code === null || trim($user_code) === '') {
			return $this->devicePage('enter', null, null, null);
		}
		if (!preg_match('/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$/D', $normalizedUserCode)) {
			$response = $this->devicePage('error', $normalizedUserCode, null, $this->l->t('The device code is invalid or has expired.'));
			$response->throttle();
			return $response;
		}

		$deviceCode = $this->deviceCodeMapper->findByUserCode($normalizedUserCode);
		if ($deviceCode === null || $this->time->getTime() >= $deviceCode->getExpiresAt()) {
			$response = $this->devicePage('error', $normalizedUserCode, null, $this->l->t('The device code is invalid or has expired.'));
			$response->throttle();
			return $response;
		}
		if ($deviceCode->getStatus() === DeviceCode::STATUS_DENIED) {
			return $this->devicePage('error', $normalizedUserCode, null, $this->l->t('This device request was denied.'));
		}
		if ($deviceCode->getStatus() !== DeviceCode::STATUS_PENDING) {
			return $this->devicePage('complete', $normalizedUserCode, null, null);
		}

		if (!$this->userSession->isLoggedIn()) {
			$returnUrl = $this->urlGenerator->linkToRoute('oidc.DeviceAuthorization.verify', [
				'user_code' => $normalizedUserCode,
			]);
			return new RedirectResponse($this->urlGenerator->linkToRoute('core.login.showLoginForm', [
				'redirect_url' => $returnUrl,
			]));
		}

		$user = $this->userSession->getUser();
		if ($user === null || !$user->isEnabled()) {
			return $this->devicePage('error', $normalizedUserCode, null, $this->l->t('The resource owner is no longer available.'));
		}

		try {
			$client = $this->clientMapper->getByUid($deviceCode->getClientId());
		} catch (ClientNotFoundException $e) {
			return $this->devicePage('error', $normalizedUserCode, null, $this->l->t('The requesting application no longer exists.'));
		}

		if (!$client->allowsGrantType('urn:ietf:params:oauth:grant-type:device_code')
			|| !$this->clientAuthorizationService->isUserAllowedForClient($user, $client)) {
			return $this->devicePage('error', $normalizedUserCode, null,
				$this->l->t('You are not allowed to authorize this application.'));
		}
		if ($client->isDcr() && $this->time->getTime() >= $client->getIssuedAt()
			+ (int)$this->appConfig->getAppValueString(Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME, Application::DEFAULT_CLIENT_EXPIRE_TIME)) {
			return $this->devicePage('error', $normalizedUserCode, null,
				$this->l->t('The requesting application has expired. Start a new request on your device.'));
		}
		// Show only the scopes the user's group ceiling lets them receive, as authorize does.
		$scope = $this->scopeCeiling->narrow($user->getUID(), $deviceCode->getScope(), $client->getAllowedScopes() ?? '', $client->getClientIdentifier());
		if ($scope === '') {
			return $this->devicePage('error', $normalizedUserCode, null, $this->l->t('You are not permitted any of the access this application requested.'));
		}
		return $this->devicePage('approve', $normalizedUserCode, $client, null, $scope);
	}

	#[NoAdminRequired]
	#[UseSession]
	#[AnonRateLimit(limit: 30, period: 60)]
	#[UserRateLimit(limit: 30, period: 60)]
	#[BruteForceProtection(action: 'oidc_device_verification')]
	public function approve(string $user_code): JSONResponse {
		$deviceCodeOrResponse = $this->loadPendingDeviceCode($user_code);
		if ($deviceCodeOrResponse instanceof JSONResponse) {
			return $deviceCodeOrResponse;
		}
		$deviceCode = $deviceCodeOrResponse;
		$user = $this->userSession->getUser();
		if ($user === null || !$user->isEnabled()) {
			return new JSONResponse(['error' => 'login_required'], Http::STATUS_UNAUTHORIZED);
		}

		try {
			$client = $this->clientMapper->getByUid($deviceCode->getClientId());
		} catch (ClientNotFoundException $e) {
			return new JSONResponse(['error' => 'invalid_request'], Http::STATUS_BAD_REQUEST);
		}
		if (!$client->allowsGrantType('urn:ietf:params:oauth:grant-type:device_code')
			|| !$this->clientAuthorizationService->isUserAllowedForClient($user, $client)) {
			return new JSONResponse(['error' => 'access_denied', 'error_description' => 'You are not allowed to authorize this application.'], Http::STATUS_FORBIDDEN);
		}

		$scope = $this->scopeCeiling->narrow($user->getUID(), $deviceCode->getScope(), $client->getAllowedScopes() ?? '', $client->getClientIdentifier());
		if ($scope === '') {
			// Nothing the user may receive: deny now, so the polling device gets
			// access_denied instead of waiting for the code to expire.
			$this->deviceCodeMapper->markDenied($deviceCode);
			return new JSONResponse(['error' => 'access_denied', 'error_description' => 'None of the requested scopes are permitted for this user.'], Http::STATUS_FORBIDDEN);
		}

		if ($client->isDcr() && $this->time->getTime() >= $client->getIssuedAt()
			+ (int)$this->appConfig->getAppValueString(Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME, Application::DEFAULT_CLIENT_EXPIRE_TIME)) {
			return new JSONResponse(['error' => 'invalid_request', 'error_description' => 'The requesting application has expired.'], Http::STATUS_BAD_REQUEST);
		}
		$transactionStarted = false;
		try {
			$this->userConsentMapper->beginChange($user->getUID(), $client->getId());
			$transactionStarted = true;
			$previous = $this->userConsentMapper->findByUserAndClient($user->getUID(), $client->getId());
			if ($previous !== null && ($previous->getExpiresAt() === null || $this->time->getTime() < $previous->getExpiresAt())) {
				foreach ([$previous->getScopesGranted(), $previous->getScopesRequested() ?? $previous->getScopesGranted()] as $oldScope) {
					$combined = implode(' ', array_unique(array_merge(
						preg_split('/ +/', trim($oldScope), -1, PREG_SPLIT_NO_EMPTY) ?: [],
						preg_split('/ +/', trim($scope), -1, PREG_SPLIT_NO_EMPTY) ?: []
					)));
					if (strlen($combined) > Application::MAX_SCOPE_LENGTH) {
						return new JSONResponse(['error' => 'invalid_scope', 'error_description' => 'Too many combined permissions. Revoke this application and try again.'], Http::STATUS_BAD_REQUEST);
					}
				}
			}
			$this->storeConsent($user->getUID(), $client, $scope, $previous);
			// Bind this device request to its reviewed subset independently of merged client consent.
			if (!$this->deviceCodeMapper->markApproved($deviceCode, $user->getUID(), $this->authenticationTime->getAuthenticationTime(), $scope)) {
				return new JSONResponse(['error' => 'invalid_request', 'error_description' => 'The request is no longer pending.'], Http::STATUS_CONFLICT);
			}

			$this->userConsentMapper->commitChange();
			$transactionStarted = false;
		} catch (\Throwable $e) {
			$this->logger->error('Could not persist device approval.', ['exception' => $e]);
			return new JSONResponse(['error' => 'server_error'], Http::STATUS_INTERNAL_SERVER_ERROR);
		} finally {
			if ($transactionStarted) {
				$this->userConsentMapper->rollbackChange();
			}
		}
		$this->logger->info('User approved an OAuth device authorization request.', ['client_id' => $client->getClientIdentifier()]);
		return new JSONResponse(['success' => true]);
	}

	#[NoAdminRequired]
	#[UseSession]
	#[AnonRateLimit(limit: 30, period: 60)]
	#[UserRateLimit(limit: 30, period: 60)]
	#[BruteForceProtection(action: 'oidc_device_verification')]
	public function deny(string $user_code): JSONResponse {
		$deviceCodeOrResponse = $this->loadPendingDeviceCode($user_code);
		if ($deviceCodeOrResponse instanceof JSONResponse) {
			return $deviceCodeOrResponse;
		}
		$user = $this->userSession->getUser();
		if ($user === null || !$user->isEnabled()) {
			return new JSONResponse(['error' => 'login_required'], Http::STATUS_UNAUTHORIZED);
		}
		if (!$this->deviceCodeMapper->markDenied($deviceCodeOrResponse)) {
			return new JSONResponse(['error' => 'invalid_request', 'error_description' => 'The request is no longer pending.'], Http::STATUS_CONFLICT);
		}
		return new JSONResponse(['success' => true]);
	}

	private function isFormUrlencodedRequest(): bool {
		$contentType = strtolower(trim(explode(';', $this->request->getHeader('Content-Type'), 2)[0]));
		return $contentType === 'application/x-www-form-urlencoded';
	}

	private function getBasicClientCredentials(): ?array {
		$authorization = $this->request->getHeader('Authorization');
		if (stripos($authorization, 'Basic ') !== 0) {
			return null;
		}
		$decoded = base64_decode(trim(substr($authorization, 6)), true);
		if ($decoded === false || !str_contains($decoded, ':')) {
			return null;
		}
		[$clientId, $clientSecret] = explode(':', $decoded, 2);
		return [urldecode($clientId), urldecode($clientSecret)];
	}

	private function hasBasicAuthorizationHeader(): bool {
		return stripos(trim($this->request->getHeader('Authorization')), 'Basic ') === 0;
	}

	private function authenticateClient(
		?string $clientId,
		?string $clientSecret,
		bool $basicAuthenticationAttempted,
	): Client|JSONResponse {
		if ($clientId === null || trim($clientId) === '') {
			return $this->invalidClient('Missing client_id.', $basicAuthenticationAttempted);
		}
		try {
			$client = $this->clientMapper->getByIdentifier($clientId);
		} catch (ClientNotFoundException $e) {
			return $this->invalidClient('Client not found.', $basicAuthenticationAttempted);
		}
		if ($client === null) {
			return $this->invalidClient('Client not found.', $basicAuthenticationAttempted);
		}
		$registeredAuthMethod = $client->getTokenEndpointAuthMethod();
		if ($registeredAuthMethod === null && $client->getType() === 'public') {
			$registeredAuthMethod = 'none';
		}
		if ($registeredAuthMethod === 'client_secret_basic' && !$basicAuthenticationAttempted) {
			return $this->invalidClient('This client must use client_secret_basic.', false);
		}
		if ($registeredAuthMethod === 'client_secret_post' && $basicAuthenticationAttempted) {
			return $this->invalidClient('This client must use client_secret_post.', true);
		}
		if ($registeredAuthMethod === 'none'
			&& ($basicAuthenticationAttempted || $clientSecret !== null)) {
			return $this->invalidClient('Public clients must not send a client secret.', $basicAuthenticationAttempted);
		}
		if ($registeredAuthMethod !== 'none'
			&& $client->getType() !== 'public'
			&& (!is_string($clientSecret) || !hash_equals($client->getSecret(), $clientSecret))) {
			return $this->invalidClient('Client authentication failed.', $basicAuthenticationAttempted);
		}
		return $client;
	}

	private function normalizeScope(?string $scope, Client $client): string|JSONResponse {
		// RFC 8628 is an OAuth 2.0 grant and does not require openid. Only use the
		// provider default when scope is omitted; never inject openid into an
		// explicit request that did not include it.
		$scopeValue = ($scope === null || trim($scope) === '')
			? Application::DEFAULT_SCOPE
			: $scope;
		if (strlen($scopeValue) > Application::MAX_SCOPE_LENGTH || !preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*$/D', $scopeValue)) {
			return $this->oauthError('invalid_scope', 'Invalid or oversized scope.');
		}
		$requested = preg_split('/\s+/', trim($scopeValue), -1, PREG_SPLIT_NO_EMPTY);
		$requested = array_values(array_unique($requested));
		$allowed = preg_split('/\s+/', trim($client->getAllowedScopes()), -1, PREG_SPLIT_NO_EMPTY);
		if ($allowed !== [] && array_diff($requested, $allowed) !== []) {
			return $this->oauthError('invalid_scope', 'One or more requested scopes are not allowed for this client.');
		}
		$normalized = implode(' ', $requested);
		if (strlen($normalized) > Application::MAX_SCOPE_LENGTH || !preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*$/D', $normalized)) {
			return $this->oauthError('invalid_scope', 'Scope must contain valid, complete OAuth scope tokens of at most ' . Application::MAX_SCOPE_LENGTH . ' bytes.');
		}
		return $normalized;
	}

	private function generateUniqueUserCode(): string {
		for ($attempt = 0; $attempt < 10; ++$attempt) {
			$candidate = $this->secureRandom->generate(8, self::USER_CODE_ALPHABET);
			if ($this->deviceCodeMapper->findByUserCode($candidate) === null) {
				return $candidate;
			}
		}
		throw new \RuntimeException('Could not allocate a unique device user code.');
	}

	private function loadPendingDeviceCode(string $userCode): DeviceCode|JSONResponse {
		$deviceCode = $this->deviceCodeMapper->findByUserCode($userCode);
		if ($deviceCode === null || $this->time->getTime() >= $deviceCode->getExpiresAt()) {
			$response = new JSONResponse(['error' => 'invalid_request', 'error_description' => 'The device code is invalid or expired.'], Http::STATUS_BAD_REQUEST);
			$response->throttle();
			return $response;
		}
		if ($deviceCode->getStatus() !== DeviceCode::STATUS_PENDING) {
			return new JSONResponse(['error' => 'invalid_request', 'error_description' => 'The request is no longer pending.'], Http::STATUS_CONFLICT);
		}
		return $deviceCode;
	}

	private function storeConsent(string $userId, Client $client, string $scope, ?UserConsent $existingConsent): void {
		$consent = $existingConsent ?? new UserConsent();
		$now = $this->time->getTime();
		if ($existingConsent === null) {
			$consent->setUserId($userId);
			$consent->setClientId($client->getId());
			$consent->setCreatedAt($now);
		}
		$validExisting = $existingConsent !== null
			&& ($existingConsent->getExpiresAt() === null || $now < $existingConsent->getExpiresAt());
		$merge = static fn (string $previous): string => implode(' ', array_values(array_unique(array_merge(
			preg_split('/ +/', trim($previous), -1, PREG_SPLIT_NO_EMPTY) ?: [],
			preg_split('/ +/', trim($scope), -1, PREG_SPLIT_NO_EMPTY) ?: []
		))));
		$granted = $merge($validExisting ? $existingConsent->getScopesGranted() : '');
		$requested = $merge($validExisting ? ($existingConsent->getScopesRequested() ?? $existingConsent->getScopesGranted()) : '');
		// Preserve complete scope tokens; do not truncate a merged permission set.
		if (strlen($granted) > Application::MAX_SCOPE_LENGTH || strlen($requested) > Application::MAX_SCOPE_LENGTH) {
			throw new \InvalidArgumentException('The combined consent scope exceeds the storage limit.');
		}
		$consent->setScopesGranted($granted);
		$consent->setScopesRequested($requested);
		$consent->setUpdatedAt($now);
		// Keep the same time-limited consent policy as ConsentController (90 days).
		// Device approval must not convert an existing expiry into permanent consent.
		$consent->setExpiresAt($now + self::CONSENT_LIFETIME);
		$this->userConsentMapper->createOrUpdate($consent);
	}

	private function devicePage(
		string $mode,
		?string $userCode,
		?Client $client,
		?string $message,
		string $scope = '',
	): TemplateResponse {
		return new TemplateResponse('oidc', 'device', [
			'mode' => $mode,
			'userCode' => $userCode ?? '',
			'clientName' => $client?->getName() ?? '',
			'scope' => $scope,
			'message' => $message ?? '',
		], $this->userSession->isLoggedIn() ? TemplateResponse::RENDER_AS_USER : TemplateResponse::RENDER_AS_GUEST);
	}

	private function invalidClient(string $description, bool $basicAuthenticationAttempted = false): JSONResponse {
		$response = $this->oauthError(
			'invalid_client',
			$description,
			$basicAuthenticationAttempted ? Http::STATUS_UNAUTHORIZED : Http::STATUS_BAD_REQUEST,
		);
		$response->throttle();
		if ($basicAuthenticationAttempted) {
			$response->addHeader('WWW-Authenticate', 'Basic realm="device_authorization"');
		}
		return $response;
	}

	private function oauthError(string $error, string $description, int $status = Http::STATUS_BAD_REQUEST): JSONResponse {
		$response = new JSONResponse(['error' => $error, 'error_description' => $description], $status);
		$response->addHeader('Cache-Control', 'no-store');
		$response->addHeader('Pragma', 'no-cache');
		return $response;
	}
}
