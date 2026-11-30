<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2022-2026 Thorsten Jagel <dev@jagel.net>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Db;

use OCA\OIDCIdentityProvider\AppInfo\Application;
use OCP\AppFramework\Db\Entity;
use OCA\OIDCIdentityProvider\Exceptions\ClientNotFoundException;
use OCA\OIDCIdentityProvider\Db\RedirectUriMapper;
use OCA\OIDCIdentityProvider\Db\CustomClaimMapper;
use OCP\AppFramework\Db\IMapperException;
use OCP\AppFramework\Db\QBMapper;
use OCP\AppFramework\Services\IAppConfig;
use OCP\Server;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\Security\ISecureRandom;
use OCP\IDBConnection;
use Psr\Log\LoggerInterface;

/**
 * @template-extends QBMapper<Client>
 */
class ClientMapper extends QBMapper {
    /** @var ITimeFactory */
    private $time;
    /** @var IAppConfig */
    private $appConfig;
    /** @var RedirectUriMapper */
    private $redirectUriMapper;
    /** @var CustomClaimMapper */
    private $customClaimMapper;
    /** @var ISecureRandom */
    private $secureRandom;
    /** @var LoggerInterface */
    private $logger;
    public const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

    /**
     * @param IDBConnection $db
     */
    public function __construct(
        IDBConnection $db,
        ITimeFactory $time,
        IAppConfig $appConfig,
        RedirectUriMapper $redirectUriMapper,
        CustomClaimMapper $customClaimMapper,
        ISecureRandom $secureRandom,
        LoggerInterface $logger
    ) {
        parent::__construct($db, 'oidc_clients');
        $this->time = $time;
        $this->appConfig = $appConfig;
        $this->redirectUriMapper = $redirectUriMapper;
        $this->customClaimMapper = $customClaimMapper;
        $this->secureRandom = $secureRandom;
        $this->logger = $logger;
    }

    public function insert(Entity $entity): Entity {
        if(!$entity->getClientIdentifier()) {
            $entity->setClientIdentifier($this->secureRandom->generate(64, self::ALNUM));
        }
        if(!$entity->getSecret()) {
            $entity->setSecret($this->secureRandom->generate(64, self::ALNUM));
        }

        $entity = parent::insert($entity);

        // insert related redirect uris
        $uris = $entity->getRedirectUris();
        if(!empty($uris)) {
            foreach ($uris as $uri) {
                $redirectUri = new RedirectUri();
                $redirectUri->setClientId($entity->getId());
                $redirectUri->setRedirectUri($uri);
                $this->redirectUriMapper->insert($redirectUri);
            }
        }

        return $entity;
    }

    public function delete(Entity $entity): Entity {
        // remove redirect uris first
        $uris = $this->redirectUriMapper->getByClientId($entity->getId());
        foreach ($uris as $uri) {
            $this->redirectUriMapper->delete($uri);
        }
        // remove custom claims
        $this->customClaimMapper->deleteByClientId($entity->getId());
        // remove RP-specific post-logout redirect URIs; global entries use
        // client_id = NULL and are intentionally not affected.
        Server::get(LogoutRedirectUriMapper::class)->deleteByClientId($entity->getId());
        Server::get(TexTargetMapper::class)->deleteByClientId($entity->getId());
        Server::get(TexSubjectClientMapper::class)->deleteAllForClientId($entity->getId());
        Server::get(DeviceCodeMapper::class)->deleteByClientId($entity->getId());
        $this->deleteRegistrationTokens($entity->getId());

        // remove user consents referencing this client to avoid orphaned rows
        try {
            $userConsentMapper = Server::get(UserConsentMapper::class);
            $userConsentMapper->deleteByClientId($entity->getId());
        } catch (\Exception $e) {
            // log and continue; do not block client deletion on consent cleanup
            $this->logger->warning('Failed to delete user consents for client '.$entity->getId().': '.$e->getMessage());
        }

        // remove the client
        $entity = parent::delete($entity);
        return $entity;
    }

    protected function mapRowToEntity(array $row): Entity {
        $entity = parent::mapRowToEntity($row);
        $entity->setRedirectUris($this->redirectUriMapper->getByClientId($entity->getId()));
        return $entity;
    }

    /**
     * @param string $clientIdentifier
     * @return Client
     * @throws ClientNotFoundException
     */
    public function getByIdentifier(string $clientIdentifier): ?Client {
        $qb = $this->db->getQueryBuilder();
        $qb
            ->select('*')
            ->from($this->tableName)
            ->where($qb->expr()->eq('client_identifier', $qb->createNamedParameter($clientIdentifier)));

        try {
            return $this->findEntity($qb);
        } catch (IMapperException $e) {
            throw new ClientNotFoundException('could not find client with client_id '. $clientIdentifier, 0, null);
        }
    }

    /**
     * @param int $id internal id of the client
     * @return Client
     * @throws ClientNotFoundException
     */
    public function getByUid(int $id): Client {
        $qb = $this->db->getQueryBuilder();
        $qb
            ->select('*')
            ->from($this->tableName)
            ->where($qb->expr()->eq('id', $qb->createNamedParameter($id, IQueryBuilder::PARAM_INT)));

        try {
            return $this->findEntity($qb);
        } catch (IMapperException $e) {
            throw new ClientNotFoundException('could not find client with id '.$id, 0, null);
        }
    }

    /**
     * @return Client[]
     */
    public function getClients(): array {
        $qb = $this->db->getQueryBuilder();
        $qb
            ->select('*')
            ->from($this->tableName);

        return $this->findEntities($qb);
    }

    /**
     * @return int Number of DCR clients
     */
    public function getNumDcrClients(): int {
        $qb = $this->db->getQueryBuilder();

        $qb
            ->selectAlias($qb->func()->count('*'), 'client_count')
            ->from($this->tableName)
            ->where($qb->expr()->eq('dcr', $qb->createNamedParameter(true, IQueryBuilder::PARAM_BOOL)));

        $result = $qb->executeQuery();
        try {
            return (int)$result->fetchOne();
        } finally {
            $result->closeCursor();
        }
    }

    /** Count and insert under the same shared database lock. */
    public function insertDynamicClient(Client $client): Client {
        $this->db->beginTransaction();
        try {
            OperationLock::acquire($this->db, OperationLock::DCR);
            if ($this->getNumDcrClients() >= 100) {
                throw new \OCA\OIDCIdentityProvider\Exceptions\DynamicClientQuotaException('Dynamic client quota reached.');
            }
            $client = $this->insert($client);
            $this->db->commit();
            return $client;
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }
    }


    /**
     * Deletes a client by its identifier.
     *
     * @param string $clientIdentifier
     * @throws ClientNotFoundException
     */
    public function deleteByIdentifier(string $clientIdentifier): bool {
        $entity = $this->getByIdentifier($clientIdentifier);
        // remove redirect uris first
        $uris = $this->redirectUriMapper->getByClientId($entity->getId());
        foreach ($uris as $uri) {
            $this->redirectUriMapper->delete($uri);
        }
        // remove custom claims
        $this->customClaimMapper->deleteByClientId($entity->getId());
        // remove RP-specific post-logout redirect URIs; global entries use
        // client_id = NULL and are intentionally not affected.
        Server::get(LogoutRedirectUriMapper::class)->deleteByClientId($entity->getId());
        Server::get(TexTargetMapper::class)->deleteByClientId($entity->getId());
        Server::get(TexSubjectClientMapper::class)->deleteAllForClientId($entity->getId());
        Server::get(DeviceCodeMapper::class)->deleteByClientId($entity->getId());
        $this->deleteRegistrationTokens($entity->getId());

        // remove user consents referencing this client to avoid orphaned rows
        try {
            $userConsentMapper = Server::get(UserConsentMapper::class);
            $userConsentMapper->deleteByClientId($entity->getId());
        } catch (\Exception $e) {
            $this->logger->warning('Failed to delete user consents for client '.$entity->getId().': '.$e->getMessage());
        }

        $qb = $this->db->getQueryBuilder();
        $qb
            ->delete($this->tableName)
            ->where($qb->expr()->eq('client_identifier', $qb->createNamedParameter($clientIdentifier)));

        return boolval($qb->executeStatement());
    }

    /**
     * delete all expired clients
     *
     */
    public function cleanUp() {
        $qb = $this->db->getQueryBuilder();
        $timeLimit = $this->time->getTime() - (int)$this->appConfig->getAppValueString(Application::APP_CONFIG_DEFAULT_CLIENT_EXPIRE_TIME, Application::DEFAULT_CLIENT_EXPIRE_TIME);

        $where = $qb->expr()->andX(
            $qb->expr()->lt('issued_at', $qb->createNamedParameter($timeLimit, IQueryBuilder::PARAM_INT)),
            $qb->expr()->eq('dcr', $qb->createNamedParameter(true, IQueryBuilder::PARAM_BOOL))
        );

        $qb
            ->select('*')
            ->from($this->tableName)
            ->where($where);

        $entities = $this->findEntities($qb);

        foreach ($entities as $entity) {
            // Delete the corresponding redirect uris
            $this->redirectUriMapper->deleteByClientId($entity->getId());
            // remove custom claims
            $this->customClaimMapper->deleteByClientId($entity->getId());
            // remove RP-specific post-logout redirect URIs for expired DCR
            // clients; legacy global entries have no client_id and survive.
            Server::get(LogoutRedirectUriMapper::class)->deleteByClientId($entity->getId());
            Server::get(TexTargetMapper::class)->deleteByClientId($entity->getId());
            Server::get(TexSubjectClientMapper::class)->deleteAllForClientId($entity->getId());
            Server::get(DeviceCodeMapper::class)->deleteByClientId($entity->getId());
            $this->deleteRegistrationTokens($entity->getId());
            // remove user consents referencing this client
            try {
                $userConsentMapper = Server::get(UserConsentMapper::class);
                $userConsentMapper->deleteByClientId($entity->getId());
            } catch (\Exception $e) {
                $this->logger->warning('Failed to delete user consents for client '.$entity->getId().': '.$e->getMessage());
            }
        }

        $qb = $this->db->getQueryBuilder();
        // issued_at < $timeLimit
        $where = $qb->expr()->andX(
            $qb->expr()->lt('issued_at', $qb->createNamedParameter($timeLimit, IQueryBuilder::PARAM_INT)),
            $qb->expr()->eq('dcr', $qb->createNamedParameter(true, IQueryBuilder::PARAM_BOOL))
        );
        $qb
            ->delete($this->tableName)
            ->where($where);
        $qb->executeStatement();
    }

    private function deleteRegistrationTokens(int $clientId): void {
        Server::get(RegistrationTokenMapper::class)->deleteByClientId($clientId);
    }

    /**
     * Bind client feature flags as integers for MariaDB compatibility.
     * Some Nextcloud/DBAL combinations serialize false as an empty string for
     * nullable boolean columns, which strict MariaDB rejects for TINYINT(1).
     */
    protected function getParameterTypeForProperty(Entity $entity, string $property) {
        if ($entity instanceof Client
            && in_array($this->db->getDatabaseProvider(), [
                IDBConnection::PLATFORM_MARIADB,
                IDBConnection::PLATFORM_MYSQL,
            ], true)
            && in_array($property, [
            'dcr',
            'texEnabled',
            'backchannelLogoutSessReq',
            'frontchannelLogoutSessReq',
        ], true)) {
            return IQueryBuilder::PARAM_INT;
        }

        return parent::getParameterTypeForProperty($entity, $property);
    }
}
