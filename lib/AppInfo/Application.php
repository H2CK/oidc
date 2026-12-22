<?php

/**
 * SPDX-FileCopyrightText: 2022-2026 Thorsten Jagel <dev@jagel.net>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\OIDCIdentityProvider\AppInfo;

use OCA\OIDCIdentityProvider\Event\TokenGenerationRequestEvent;
use OCA\OIDCIdentityProvider\Event\TokenValidationRequestEvent;
use OCA\OIDCIdentityProvider\Http\WellKnown\WebFingerHandler;
use OCA\OIDCIdentityProvider\Http\WellKnown\OIDCDiscoveryHandler;
use OCA\OIDCIdentityProvider\Http\BasicAuthRequestSanitizer;
use OCA\OIDCIdentityProvider\Listener\AddMissingIndicesListener;
use OCA\OIDCIdentityProvider\Listener\BackChannelLogoutListener;
use OCA\OIDCIdentityProvider\Listener\SessionManagementLoginListener;
use OCA\OIDCIdentityProvider\Listener\TokenGenerationRequestListener;
use OCA\OIDCIdentityProvider\Listener\TokenValidationRequestListener;
use OCA\OIDCIdentityProvider\Listener\UserDeletedListener;
use OCA\OIDCIdentityProvider\Middleware\LogoutMiddleware;
use OCP\AppFramework\App;
use OCP\AppFramework\Bootstrap\IBootContext;
use OCP\AppFramework\Bootstrap\IBootstrap;
use OCP\AppFramework\Bootstrap\IRegistrationContext;
use OCP\DB\Events\AddMissingIndicesEvent;
use OCP\User\Events\BeforeUserLoggedOutEvent;
use OCP\User\Events\UserLoggedInEvent;
use OCP\User\Events\UserDeletedEvent;
use OCP\User\Events\UserChangedEvent;
use OCP\User\Events\UserLoggedInWithCookieEvent;

class Application extends App implements IBootstrap
{
    public const APP_ID = 'oidc';

    public const DEFAULT_SCOPE = 'openid';
    // Space-delimited scope lists are stored as TEXT; this bounds request, URL and JWT size.
    public const MAX_SCOPE_LENGTH = 4096;
    public const DEFAULT_EXPIRE_TIME = '900';
    public const AUTHORIZATION_CODE_LIFETIME = 600;
    public const DEFAULT_REFRESH_EXPIRE_TIME = '900';
    public const DEFAULT_REFRESH_REPLAY_GRACE_SECONDS = '5';
    public const DEFAULT_CLIENT_EXPIRE_TIME = '3600';
    public const DEFAULT_ALLOW_USER_SETTINGS = 'enabled';
    public const DEFAULT_RESTRICT_USER_INFORMATION = 'no';
    public const DEFAULT_TOKEN_TYPE = 'opaque';
    public const DEFAULT_PROVIDE_REFRESH_TOKEN_ALWAYS = 'false';
    public const DEFAULT_ALLOW_SUBDOMAIN_WILDCARDS = 'false';
    /** Legacy QR-code compatibility is opt-in; the default follows RFC 8628. */
    public const DEFAULT_DEVICE_CODE_IN_VERIFICATION_URI = 'false';

    public const DEFAULT_DISABLE_AUTH_CLIENT_SECRET_BASIC = false;
    public const DEFAULT_ALWAYS_INCLUDE_SCOPE_CLAIMS = false;

    public const GROUP_CLAIM_TYPE_GID = 'gid';
    public const GROUP_CLAIM_TYPE_DISPLAYNAME = 'displayname';

    public const APP_CONFIG_DEFAULT_EXPIRE_TIME = 'expire_time';
    public const APP_CONFIG_DEFAULT_REFRESH_EXPIRE_TIME = 'refresh_expire_time';
    public const APP_CONFIG_REFRESH_REPLAY_GRACE_SECONDS = 'refresh_replay_grace_seconds';
    public const APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME = 'client_expire_time';
    public const APP_CONFIG_OVERWRITE_EMAIL_VERIFIED = 'overwrite_email_verified';
    public const APP_CONFIG_DYNAMIC_CLIENT_REGISTRATION = 'dynamic_client_registration';
    public const APP_CONFIG_WEBFINGER_ACCT_DISCLOSURE = 'webfinger_acct_disclosure';
    public const DEFAULT_WEBFINGER_ACCT_DISCLOSURE = 'false';
    public const APP_CONFIG_ALLOW_USER_SETTINGS = 'allow_user_settings';
    public const APP_CONFIG_RESTRICT_USER_INFORMATION = 'restrict_user_information';
    public const APP_CONFIG_GROUP_CLAIM_TYPE = 'group_claim_type';
    public const APP_CONFIG_ROLES_CLAIM_TYPE = 'role_claim_type';
    public const APP_CONFIG_DEFAULT_TOKEN_TYPE = 'default_token_type';
    public const APP_CONFIG_PROVIDE_REFRESH_TOKEN_ALWAYS = 'provide_refresh_token_always';
    public const APP_CONFIG_ALLOW_SUBDOMAIN_WILDCARDS = 'allow_subdomain_wildcards';
    public const APP_CONFIG_DEVICE_CODE_IN_VERIFICATION_URI = 'device_code_in_verification_uri';
    public const APP_CONFIG_ALWAYS_INCLUDE_SCOPE_CLAIMS = 'always_include_scope_claims';
    public const APP_CONFIG_DISABLE_AUTH_CLIENT_SECRET_BASIC = 'disable_auth_client_secret_basic';

    public function __construct()
    {
        parent::__construct(self::APP_ID);
    }

    public function register(IRegistrationContext $context): void
    {
        // Register the composer autoloader for packages shipped by this app
        require_once __DIR__ . '/../../vendor/autoload.php';

        $this->getContainer()->get(BasicAuthRequestSanitizer::class)->sanitize();
        // Register WebFingerHandler
        $context->registerWellKnownHandler(WebFingerHandler::class);
        // Register OIDCDiscoveryHandler
        $context->registerWellKnownHandler(OIDCDiscoveryHandler::class);

        $context->registerEventListener(UserDeletedEvent::class, UserDeletedListener::class);
        $context->registerEventListener(TokenValidationRequestEvent::class, TokenValidationRequestListener::class);
        $context->registerEventListener(TokenGenerationRequestEvent::class, TokenGenerationRequestListener::class);
        $context->registerEventListener(BeforeUserLoggedOutEvent::class, BackChannelLogoutListener::class);
        $context->registerEventListener(UserChangedEvent::class, BackChannelLogoutListener::class);
        $context->registerEventListener(UserLoggedInEvent::class, SessionManagementLoginListener::class);
        $context->registerEventListener(UserLoggedInWithCookieEvent::class, SessionManagementLoginListener::class);
        $context->registerEventListener(AddMissingIndicesEvent::class, AddMissingIndicesListener::class);

        // Run globally so the response middleware can complete browser
        // Front-Channel Logout whenever the public BeforeUserLoggedOutEvent
        // marked the current request as a real logout. No internal OC\\Core
        // controller class is used for logout detection.
        $context->registerMiddleware(LogoutMiddleware::class, true);
    }

    public function boot(IBootContext $context): void
    {
        // Currently not needed
    }
}
