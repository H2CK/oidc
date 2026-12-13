<?php

declare(strict_types=1);

/** SPDX-License-Identifier: AGPL-3.0-or-later */
namespace OCA\OIDCIdentityProvider\Tests\Integration;

use OCA\OIDCIdentityProvider\Db\AccessToken;
use OCA\OIDCIdentityProvider\Db\AccessTokenMapper;
use OCA\OIDCIdentityProvider\Db\BackChannelSessionMapper;
use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCP\AppFramework\App;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;
use PHPUnit\Framework\TestCase;

class BackChannelSessionMapperIntegrationTest extends TestCase {
    private const ISSUER = 'https://op.example.test/cloud';

    public function testCorrelationsSurviveGrantDeletionAndRemainIsolated(): void {
        $container = (new App('oidc'))->getContainer();
        $mapper = $container->get(BackChannelSessionMapper::class);
        $tokens = $container->get(AccessTokenMapper::class);
        $clients = $container->get(ClientMapper::class);
        $db = $container->get(IDBConnection::class);
        $user = 'logout-test-' . bin2hex(random_bytes(8));
        $otherUser = strtoupper($user);
        $client = $clients->insert(new Client('Administrative logout fixture', []));
        $clientId = (int)$client->getId();
        try {
            $mapper->remember($user, $clientId, 'first-browser', self::ISSUER);
            $mapper->remember($user, $clientId, 'first-browser', self::ISSUER);
            $mapper->remember($otherUser, $clientId, 'other-browser', self::ISSUER);
            // Exercise keyset pagination and deduplication, not just a single page.
            for ($i = 0; $i < 100; $i++) {
                $mapper->remember($user, $clientId, 'browser-' . $i, self::ISSUER);
            }

            $grant = new AccessToken();
            $grant->setClientId($clientId);
            $grant->setUserId($user);
            $grant->setScope('openid');
            $grant->setHashedCode(hash('sha512', random_bytes(16)));
            $grant->setAccessToken('fixture-' . bin2hex(random_bytes(16)));
            $grant->setCreated(1);
            $grant->setRefreshed(1);
            $grant->setExpiresAt(2);
            $grant->setNonce('');
            $grant->setResource('');
            $grant->setCodeChallenge('');
            $grant->setCodeChallengeMethod('');
            $grant->setSid('first-browser');
            $grant = $tokens->insert($grant);
            $tokens->delete($grant);

            $rows = iterator_to_array($mapper->forUser($user));
            self::assertCount(101, $rows);
            self::assertCount(101, array_unique(array_column($rows, 'session_key')));
            self::assertContains('first-browser', array_column($rows, 'sid'));
            self::assertNotContains('other-browser', array_column($rows, 'sid'));
            self::assertSame(['other-browser'], array_column(iterator_to_array($mapper->forUser($otherUser)), 'sid'));

            $key = BackChannelSessionMapper::key($clientId, 'first-browser', self::ISSUER);
            self::assertSame(self::ISSUER, $mapper->find($key)['issuer']);
            // A SID cannot be reassigned to another subject.
            try {
                $mapper->remember($otherUser, $clientId, 'first-browser', self::ISSUER);
                self::fail('Conflicting session correlation was accepted.');
            } catch (\RuntimeException) {
                self::assertSame(hash('sha256', $user), $mapper->find($key)['user_hash']);
            }
            $mapper->forget($key);
            self::assertNull($mapper->find($key));
            self::assertCount(100, iterator_to_array($mapper->forUser($user)));
            $mapper->deleteByUserId($user);
            self::assertSame([], iterator_to_array($mapper->forUser($user)));
            self::assertCount(1, iterator_to_array($mapper->forUser($otherUser)));

            // The database-level client deletion cascade also covers expired
            // dynamic registrations, not only explicit client removal.
            $qb = $db->getQueryBuilder();
            $qb->delete('oidc_clients')
                ->where($qb->expr()->eq('id', $qb->createNamedParameter($clientId, IQueryBuilder::PARAM_INT)))
                ->executeStatement();
            self::assertSame([], iterator_to_array($mapper->forUser($otherUser)));
        } finally {
            $tokens->deleteByUserAndClient($user, $clientId);
            $mapper->deleteByUserId($user);
            $mapper->deleteByUserId($otherUser);
            $qb = $db->getQueryBuilder();
            $qb->delete('oidc_clients')
                ->where($qb->expr()->eq('id', $qb->createNamedParameter($clientId, IQueryBuilder::PARAM_INT)))
                ->executeStatement();
        }
    }
}
