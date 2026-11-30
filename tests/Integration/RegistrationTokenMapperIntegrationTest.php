<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Thorsten Jagel
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\OIDCIdentityProvider\Tests\Integration;

use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\RegistrationToken;
use OCA\OIDCIdentityProvider\Db\RegistrationTokenMapper;
use OCA\OIDCIdentityProvider\Exceptions\ClientNotFoundException;
use OCP\AppFramework\Db\DoesNotExistException;
use OCP\Server;

#[\PHPUnit\Framework\Attributes\Group(name: 'DB')]
class RegistrationTokenMapperIntegrationTest extends \Test\TestCase {
	private RegistrationTokenMapper $mapper;
	private ClientMapper $clientMapper;

	protected function setUp(): void {
		parent::setUp();

		$app = new \OCP\AppFramework\App('oidc');
		$this->mapper = Server::get(RegistrationTokenMapper::class);
		$this->clientMapper = Server::get(ClientMapper::class);
	}

	public function testCleanUpDeletesSupersededNullExpiryTokens(): void {
		$client = $this->insertClient();
		$graceClient = $this->insertClient();
		$expiredClient = $this->insertClient();
		$createdAt = time();

		$staleToken = $this->insertToken($client->getId(), $createdAt, null);
		$currentToken = $this->insertToken($client->getId(), $createdAt, null);
		$graceToken = $this->insertToken($graceClient->getId(), $createdAt, time() + 60);
		$expiredToken = $this->insertToken($expiredClient->getId(), $createdAt, time() - 1);
		$orphanToken = $this->insertToken(random_int(1000000000, 2147483647), $createdAt, null);

		try {
			$this->mapper->cleanUp(time());

			$this->assertTokenDoesNotExist($staleToken->getToken());
			$this->assertSame($currentToken->getId(), $this->mapper->getByToken($currentToken->getToken())->getId());
			$this->assertSame($graceToken->getId(), $this->mapper->getByToken($graceToken->getToken())->getId());
			$this->assertTokenDoesNotExist($expiredToken->getToken());
			$this->assertTokenDoesNotExist($orphanToken->getToken());
		} finally {
			$this->deleteClientIfPresent($client);
			$this->deleteClientIfPresent($graceClient);
			$this->deleteClientIfPresent($expiredClient);
			$this->mapper->deleteByClientId($orphanToken->getClientId());
		}
	}

	public function testClientDeletionImmediatelyDeletesRegistrationTokens(): void {
		$client = $this->insertClient();
		$token = $this->insertToken($client->getId(), time(), null);

		try {
			$this->clientMapper->delete($client);

			$this->assertTokenDoesNotExist($token->getToken());
		} finally {
			$this->deleteClientIfPresent($client);
			$this->mapper->deleteByClientId($client->getId());
		}
	}

	public function testDeleteByIdentifierImmediatelyDeletesRegistrationTokens(): void {
		$client = $this->insertClient();
		$token = $this->insertToken($client->getId(), time(), null);

		try {
			$this->assertTrue($this->clientMapper->deleteByIdentifier($client->getClientIdentifier()));

			$this->assertTokenDoesNotExist($token->getToken());
		} finally {
			$this->deleteClientIfPresent($client);
			$this->mapper->deleteByClientId($client->getId());
		}
	}

	private function insertClient(): Client {
		$client = new Client('Registration token cleanup test', []);
		$client->setClientIdentifier(bin2hex(random_bytes(32)));
		$client->setSecret(bin2hex(random_bytes(32)));
		$client->setDcr(true);

		return $this->clientMapper->insert($client);
	}

	private function insertToken(int $clientId, int $createdAt, ?int $expiresAt): RegistrationToken {
		$token = new RegistrationToken();
		$token->setClientId($clientId);
		$token->setToken(bin2hex(random_bytes(32)));
		$token->setCreatedAt($createdAt);
		$token->setExpiresAt($expiresAt);

		return $this->mapper->insert($token);
	}

	private function deleteClientIfPresent(Client $client): void {
		try {
			$storedClient = $this->clientMapper->getByIdentifier($client->getClientIdentifier());
			$this->clientMapper->delete($storedClient);
		} catch (ClientNotFoundException) {
			return;
		}
	}

	private function assertTokenDoesNotExist(string $token): void {
		$this->assertFalse($this->tokenExists($token));
	}

	private function tokenExists(string $token): bool {
		try {
			$this->mapper->getByToken($token);
			return true;
		} catch (DoesNotExistException) {
			return false;
		}
	}
}
