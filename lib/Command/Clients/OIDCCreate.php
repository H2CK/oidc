<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2022-2026 Thorsten Jagel <dev@jagel.net>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\OIDCIdentityProvider\Command\Clients;

use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\TexTargetMapper;
use OCA\OIDCIdentityProvider\Db\TexTargets;
use OCA\OIDCIdentityProvider\Db\TexSubjectClient;
use OCA\OIDCIdentityProvider\Db\TexSubjectClientMapper;
use OCA\OIDCIdentityProvider\Service\BackChannelLogoutService;
use OCA\OIDCIdentityProvider\Service\FrontChannelLogoutService;
use OCA\OIDCIdentityProvider\Service\RedirectUriService;
use OCA\OIDCIdentityProvider\Exceptions\CliException;
use OCA\OIDCIdentityProvider\AppInfo\Application;

use OCP\AppFramework\Services\IAppConfig;
use OCP\Server;

use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class OIDCCreate extends Command
{
    /** @var IAppConfig */
    private $appconf;

    /** @var ClientMapper */
    private $mapper;
    /** @var RedirectUriSevice */
    private $redirectUriService;

    public function __construct(
        IAppConfig $appconf,
        ClientMapper $mapper,
        RedirectUriService $redirectUriService,
    ) {
        parent::__construct();
        $this->appconf = $appconf;
        $this->mapper = $mapper;
        $this->redirectUriService = $redirectUriService;
    }

    protected function configure(): void
    {
        $this
            ->setName('oidc:create')
            ->setDescription('Create oidc client')
            ->addArgument(
                'name',
                InputArgument::REQUIRED,
                'The name of the client'
            )
            ->addArgument(
                'redirect_uris',
                InputArgument::OPTIONAL | InputArgument::IS_ARRAY,
                'An array of redirect uris (omit for clients that never use a redirect-based flow)'
            )
            ->addOption(
                'algorithm',
                'a',
                InputOption::VALUE_REQUIRED,
                'The signing algorithm to use. Can be ´RS256´ or ´HS256´.',
                'RS256'
            )
            ->addOption(
                'flow',
                'f',
                InputOption::VALUE_REQUIRED,
                'The flow type to use for authentication. Can be ´code´ or ´code id_token´.',
                'code'
            )
            ->addOption(
                'type',
                't',
                InputOption::VALUE_REQUIRED,
                'The type of the client. Can be ´public´ or ´confidential´.',
                'confidential'
            )
            ->addOption(
                'token_type',
                null,
                InputOption::VALUE_OPTIONAL,
                'The type of the access token created for the client. If set to ´jwt´ a RFC9068 conforming access token is generated.',
                null
            )
            ->addOption(
                'allowed_scopes',
                null,
                InputOption::VALUE_OPTIONAL,
                'The allowed scopes for the client. E.g. ´openid profile roles´. If not defined any scope is accepted.',
                ''
            )
            ->addOption(
                'email_regex',
                null,
                InputOption::VALUE_OPTIONAL,
                'The regular expression to select the used email from all email addresses of a user (primary and secondary). If not set always the primary email address will be used.',
                ''
            )
            ->addOption(
                'client_id',
                null,
                InputOption::VALUE_OPTIONAL,
                'The client id to be used. If not provided the client id will be generated internally. Requirements: printable ASCII except : and length 32-64',
                ''
            )
            ->addOption(
                'client_secret',
                null,
                InputOption::VALUE_OPTIONAL,
                'The client secret to be used. If not provided the client secret will be generated internally. Requirements: printable ASCII except : and length 32-64',
                ''
            )
            ->addOption(
                'resource_url',
                null,
                InputOption::VALUE_OPTIONAL,
                'The resource URL for this client (RFC 9728). Must be a valid URL with max length 512 characters.',
                ''
            )
            ->addOption(
                'backchannel_logout_uri',
                null,
                InputOption::VALUE_OPTIONAL,
                'OpenID Connect Back-Channel Logout URI for this client.',
                ''
            )
            ->addOption(
                'backchannel_logout_session_required',
                null,
                InputOption::VALUE_NONE,
                'Require the sid claim in Back-Channel Logout Tokens for this client.'
            )
            ->addOption(
                'frontchannel_logout_uri',
                null,
                InputOption::VALUE_OPTIONAL,
                'OpenID Connect Front-Channel Logout URI for this client.',
                ''
            )
            ->addOption(
                'frontchannel_logout_session_required',
                null,
                InputOption::VALUE_NONE,
                'Require iss and sid parameters in Front-Channel Logout requests for this client.'
            )
            ->addOption(
                'tex_enabled',
                null,
                InputOption::VALUE_NONE,
                'Enable Token Exchange for this client according to RFC 8693.'
            )
            ->addOption(
                'tex_allowed_scopes',
                null,
                InputOption::VALUE_OPTIONAL,
                'Scopes that may be requested during Token Exchange (RFC 8693), separated by spaces.',
                ''
            )
            ->addOption(
                'tex_target_resource',
                null,
                InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY,
                'Allowed target resource URL for Token Exchange (RFC 8693). Repeat this option for multiple targets.',
                []
            )
            ->addOption(
                'tex_allowed_subject_client',
                null,
                InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY,
                'Client ID whose access tokens may be used as subject_token. Repeat this option for multiple clients. Required when Token Exchange is enabled.',
                []
            );
    }

    protected function getTexTargetMapper(): TexTargetMapper
    {
        return Server::get(TexTargetMapper::class);
    }

    protected function getTexSubjectClientMapper(): TexSubjectClientMapper
    {
        return Server::get(TexSubjectClientMapper::class);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            // Get token type from option or use configured default
            $tokenType = $input->getOption('token_type');
            if (empty($tokenType)) {
                $tokenType = $this->appconf->getAppValueString(
                    Application::APP_CONFIG_DEFAULT_TOKEN_TYPE,
                    Application::DEFAULT_TOKEN_TYPE
                );
            }

            $redirect_uris = $input->getArgument('redirect_uris');
            foreach ($redirect_uris as $uri) {
                if (!$this->redirectUriService->isValidRedirectUri($uri, $this->appconf->getAppValueString(Application::APP_CONFIG_ALLOW_SUBDOMAIN_WILDCARDS, Application::DEFAULT_ALLOW_SUBDOMAIN_WILDCARDS) === 'true')) {
                    throw new CliException("The redirect uri '$uri' is not valid according to the configured redirect uri rules.");
                }
            }

            if ($input->getOption('type') === 'public' && $input->getOption('tex_enabled')) {
                throw new CliException('Token Exchange cannot be enabled for public clients.');
            }

            foreach (['allowed_scopes', 'tex_allowed_scopes'] as $option) {
                if (strlen((string)$input->getOption($option)) > Application::MAX_SCOPE_LENGTH) {
                    throw new CliException("--$option exceeds the maximum length of " . Application::MAX_SCOPE_LENGTH . ' characters.');
                }
            }

            // create new client
            $client = new Client(
                $input->getArgument('name'),
                $redirect_uris,
                $input->getOption('algorithm'),
                $input->getOption('type'),
                $input->getOption('flow'),
                $tokenType,
                $input->getOption('allowed_scopes'),
                $input->getOption('email_regex')
            );
            $clientId = $input->getOption('client_id');
            $clientSecret = $input->getOption('client_secret');
            if (isset($clientId) && trim($clientId) !== '') {
                if (filter_var($clientId, FILTER_VALIDATE_REGEXP, array("options" => array("regexp" => "/^[\x21-\x39\x3B-\x7E]{32,64}$/"))) === false) {
                    throw new CliException("Your clientId must comply with the following rules: printable ASCII except : and length 32-64");
                }
                $client->setClientIdentifier($clientId);
            }

            if (isset($clientSecret) && trim($clientSecret) !== '') {
                if (filter_var($clientSecret, FILTER_VALIDATE_REGEXP, array("options" => array("regexp" => "/^[\x21-\x39\x3B-\x7E]{32,64}$/"))) === false) {
                    throw new CliException("Your clientSecret must comply with the following rules: printable ASCII except : and length 32-64");
                }
                $client->setSecret($clientSecret);
            }

            $resourceUrl = $input->getOption('resource_url');
            if (isset($resourceUrl) && trim($resourceUrl) !== '') {
                $resourceUrl = trim($resourceUrl);

                // Enforce 512 character limit (matching database schema)
                if (mb_strlen($resourceUrl) > 512) {
                    throw new CliException("The resource URL exceeds the maximum length of 512 characters.");
                }

                // Validate URL format
                if (!filter_var($resourceUrl, FILTER_VALIDATE_URL)) {
                    throw new CliException("The resource URL '$resourceUrl' is not a valid URL.");
                }

                $client->setResourceUrl($resourceUrl);
            }

            $backchannelLogoutUri = trim((string)$input->getOption('backchannel_logout_uri'));
            if ($backchannelLogoutUri !== '') {
                if (!BackChannelLogoutService::isValidBackChannelLogoutUri($backchannelLogoutUri, $client->getType())) {
                    throw new CliException("The Back-Channel Logout URI '$backchannelLogoutUri' is not valid.");
                }
                $client->setBackchannelLogoutUri($backchannelLogoutUri);
            }

            $backchannelLogoutSessionRequired = (bool)$input->getOption('backchannel_logout_session_required');
            if ($backchannelLogoutSessionRequired && $client->getBackchannelLogoutUri() === null) {
                throw new CliException('--backchannel_logout_session_required requires --backchannel_logout_uri.');
            }
            $client->setBackchannelLogoutSessionRequired($backchannelLogoutSessionRequired);

            $frontchannelLogoutUri = trim((string)$input->getOption('frontchannel_logout_uri'));
            if ($frontchannelLogoutUri !== '') {
                if (!FrontChannelLogoutService::isValidForRedirectUris($frontchannelLogoutUri, $client->getType(), $redirect_uris)) {
                    throw new CliException("The Front-Channel Logout URI '$frontchannelLogoutUri' must be an absolute HTTPS URI without a fragment (HTTP is allowed only for confidential clients) and its scheme, host, and effective port must match a configured redirect URI.");
                }
                $client->setFrontchannelLogoutUri($frontchannelLogoutUri);
            }
            $frontchannelLogoutSessionRequired = (bool)$input->getOption('frontchannel_logout_session_required');
            if ($frontchannelLogoutSessionRequired && $client->getFrontchannelLogoutUri() === null) {
                throw new CliException('--frontchannel_logout_session_required requires --frontchannel_logout_uri.');
            }
            $client->setFrontchannelLogoutSessionRequired($frontchannelLogoutSessionRequired);

            $client->setTexEnabled((bool)$input->getOption('tex_enabled'));
            $client->setTexAllowedScopes(trim((string)$input->getOption('tex_allowed_scopes')) ?: null);
            if ($client->getTexEnabled() && $client->getTexAllowedScopes() === null) {
                throw new CliException('At least one --tex_allowed_scopes scope must be specified when Token Exchange is enabled.');
            }

            $allowedSubjectClientIdentifiers = array_values(array_unique(array_filter(
                array_map(static fn ($value): string => trim((string)$value), (array)$input->getOption('tex_allowed_subject_client')),
                static fn (string $value): bool => $value !== ''
            )));
            if ($client->getTexEnabled() && $allowedSubjectClientIdentifiers === []) {
                throw new CliException('At least one --tex_allowed_subject_client must be specified when Token Exchange is enabled.');
            }

            // Resolve all existing source clients before inserting the new client so
            // a typo cannot leave a partially configured client behind. The newly
            // created client itself can be selected when an explicit --client_id is
            // supplied and repeated as --tex_allowed_subject_client.
            $resolvedSubjectClientIds = [];
            $deferredSelfIdentifier = null;
            foreach ($allowedSubjectClientIdentifiers as $subjectClientIdentifier) {
                if (isset($clientId) && trim((string)$clientId) !== '' && $subjectClientIdentifier === $clientId) {
                    $deferredSelfIdentifier = $subjectClientIdentifier;
                    continue;
                }
                try {
                    $subjectClient = $this->mapper->getByIdentifier($subjectClientIdentifier);
                } catch (\Exception $e) {
                    throw new CliException("Unknown Token Exchange subject client '$subjectClientIdentifier'.");
                }
                if ($subjectClient === null) {
                    throw new CliException("Unknown Token Exchange subject client '$subjectClientIdentifier'.");
                }
                $resolvedSubjectClientIds[] = $subjectClient->getId();
            }

            $texTargetUrls = [];
            foreach ($input->getOption('tex_target_resource') as $resourceUrl) {
                $resourceUrl = trim($resourceUrl);
                if (mb_strlen($resourceUrl) > 512 || !filter_var($resourceUrl, FILTER_VALIDATE_URL)) {
                    throw new CliException("The Token Exchange target '$resourceUrl' is not a valid URL or exceeds the maximum length of 512 characters.");
                }
                $texTargetUrls[] = $resourceUrl;
            }

            // insert new client into database
            $client = $this->mapper->insert($client);

            $texTargetMapper = $this->getTexTargetMapper();
            foreach ($texTargetUrls as $resourceUrl) {
                $texTarget = new TexTargets();
                $texTarget->setClientId($client->getId());
                $texTarget->setResourceUrl($resourceUrl);
                $texTarget->setCreated(time());
                $texTarget->setUsedAt(0);
                $texTargetMapper->insert($texTarget);
            }

            $texSubjectClientMapper = $this->getTexSubjectClientMapper();
            if ($deferredSelfIdentifier !== null) {
                $resolvedSubjectClientIds[] = $client->getId();
            }
            foreach (array_values(array_unique($resolvedSubjectClientIds)) as $subjectClientId) {
                $entry = new TexSubjectClient();
                $entry->setClientId($client->getId());
                $entry->setSubjectClientId($subjectClientId);
                $texSubjectClientMapper->insert($entry);
            }

            // print client as pretty json
            $output->writeln(json_encode($client, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
            return Command::SUCCESS;
        } catch (\Exception $e) {
            // handle any errors and output a message
            $output->writeln("<error>Error: {$e->getMessage()}</error>");
            return Command::FAILURE;
        }
    }
}
