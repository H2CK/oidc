<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2022-2026 Thorsten Jagel <dev@jagel.net>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Db;

use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Db\QBMapper;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;

/**
 * @template-extends QBMapper<RegistrationToken>
 */
class RegistrationTokenMapper extends QBMapper {

	public function __construct(IDBConnection $db) {
		parent::__construct($db, 'oidc_reg_tokens', RegistrationToken::class);
	}

	/**
	 * Get a registration token by its token string
	 *
	 * @param string $token The token string
	 * @return RegistrationToken
	 * @throws DoesNotExistException if token not found
	 */
	public function getByToken(string $token): RegistrationToken {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')
			->from($this->getTableName())
			->where($qb->expr()->eq('token', $qb->createNamedParameter($token)));

		return $this->findEntity($qb);
	}

	/**
	 * Get the current (most recent) token for a client
	 *
	 * @param int $clientId The client ID
	 * @return RegistrationToken|null
	 */
	public function getCurrentToken(int $clientId): ?RegistrationToken {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')
			->from($this->getTableName())
			->where($qb->expr()->eq('client_id', $qb->createNamedParameter($clientId, IQueryBuilder::PARAM_INT)))
			->orderBy('created_at', 'DESC')
			->addOrderBy('id', 'DESC')
			->setMaxResults(1);

		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException $e) {
			return null;
		}
	}

	/**
	 * Delete all registration tokens for a client
	 *
	 * @param int $clientId The client ID
	 */
	public function deleteByClientId(int $clientId): void {
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('client_id', $qb->createNamedParameter($clientId, IQueryBuilder::PARAM_INT)))
			->executeStatement();
	}

	/**
	 * Clean up expired and superseded registration tokens
	 *
	 * @param int $expiryThreshold Unix timestamp - tokens expiring before this will be deleted
	 */
	public function cleanUp(int $expiryThreshold): void {
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->lt('expires_at', $qb->createNamedParameter($expiryThreshold, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->isNotNull('expires_at'))
			->executeStatement();

		$qb = $this->db->getQueryBuilder();
		$qb->select('r.id', 'r.client_id', 'r.created_at', 'r.expires_at')
			->selectAlias('c.id', 'existing_client_id')
			->from($this->getTableName(), 'r')
			->leftJoin('r', 'oidc_clients', 'c', $qb->expr()->eq('r.client_id', 'c.id'))
			->orderBy('r.client_id', 'ASC')
			->addOrderBy('r.created_at', 'DESC')
			->addOrderBy('r.id', 'DESC');

		$result = $qb->executeQuery();
		$staleTokenIds = [];
		$orphanTokenIds = [];
		$currentClientId = null;
		$currentTokenId = null;

		try {
			foreach ($result->iterateAssociative() as $row) {
				$clientId = (int)$row['client_id'];
				$tokenId = (int)$row['id'];
				if ($clientId !== $currentClientId) {
					$currentClientId = $clientId;
					$currentTokenId = $tokenId;
				}

				if ($row['existing_client_id'] === null) {
					$orphanTokenIds[] = $tokenId;
				} elseif ($row['expires_at'] === null && $tokenId !== $currentTokenId) {
					$staleTokenIds[] = $tokenId;
				}
			}
		} finally {
			$result->closeCursor();
		}

		$this->deleteByIds($staleTokenIds, true);
		$this->deleteByIds($orphanTokenIds);
	}

	/**
	 * @param list<int> $tokenIds
	 */
	private function deleteByIds(array $tokenIds, bool $onlyWithoutExpiry = false): void {
		foreach (array_chunk($tokenIds, 500) as $tokenIdBatch) {
			$qb = $this->db->getQueryBuilder();
			$qb->delete($this->getTableName())
				->where($qb->expr()->in('id', $qb->createNamedParameter($tokenIdBatch, IQueryBuilder::PARAM_INT_ARRAY)));
			if ($onlyWithoutExpiry) {
				$qb->andWhere($qb->expr()->isNull('expires_at'));
			}
			$qb->executeStatement();
		}
	}
}
