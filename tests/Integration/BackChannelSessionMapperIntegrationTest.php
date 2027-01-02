<?php

declare(strict_types=1);

/** SPDX-License-Identifier: AGPL-3.0-or-later */
namespace OCA\OIDCIdentityProvider\Tests\Integration;

use OCA\OIDCIdentityProvider\BackgroundJob\BackChannelLogoutRetryJob;
use OCA\OIDCIdentityProvider\Db\AccessToken;
use OCA\OIDCIdentityProvider\Db\AccessTokenMapper;
use OCA\OIDCIdentityProvider\Db\BackChannelSessionMapper;
use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\RecentSessionMapper;
use OCA\OIDCIdentityProvider\Exceptions\AccessTokenNotFoundException;
use OCA\OIDCIdentityProvider\Service\BackChannelLogoutService;
use OCA\OIDCIdentityProvider\Util\JwtGenerator;
use OCP\AppFramework\App;
use OCP\AppFramework\Services\IAppConfig;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\IJobList;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;
use OCP\Http\Client\IClient;
use OCP\Http\Client\IClientService;
use OCP\Http\Client\IResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IURLGenerator;
use OCP\Security\ISecureRandom;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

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
    public function testExpiredGrantStillDeliversLogoutWithoutAnOpBrowserSession(): void {
        $container = (new App('oidc'))->getContainer();
        $mapper = $container->get(BackChannelSessionMapper::class);
        $clients = $container->get(ClientMapper::class);
        $db = $container->get(IDBConnection::class);
        $user = 'expiry-test-' . bin2hex(random_bytes(8));
        $other = 'other-' . $user;
        $client = new Client('Expired grant logout fixture', []);
        $client->setBackchannelLogoutUri('https://rp.example.test/logout');
        $client->setBackchannelLogoutSessionRequired(true);
        $client = $clients->insert($client);
        $clientId = (int)$client->getId();

        // The clock and token ages are synthetic and do not affect server
        // configuration. The actual cleanup mapper runs against the test DB.
        $time = $this->createMock(ITimeFactory::class);
        $time->method('getTime')->willReturn(1000);
        $config = $this->createMock(IAppConfig::class);
        $config->method('getAppValueString')->willReturn('900');
        $tokens = new AccessTokenMapper($db, $time, $config);
        try {
            $expired = $this->insertGrant($tokens, $clientId, $user, 'expired-browser', 1);
            $live = $this->insertGrant($tokens, $clientId, $other, 'other-browser', 101);
            $mapper->remember($user, $clientId, 'expired-browser', self::ISSUER);
            $mapper->remember($other, $clientId, 'other-browser', self::ISSUER);

            $tokens->cleanUp();
            try {
                $tokens->getById($expired->getId());
                self::fail('Expired grant survived cleanup.');
            } catch (AccessTokenNotFoundException) {
                self::assertSame($live->getId(), $tokens->getById($live->getId())->getId());
            }

            $key = BackChannelSessionMapper::key($clientId, 'expired-browser', self::ISSUER);
            $otherKey = BackChannelSessionMapper::key($clientId, 'other-browser', self::ISSUER);
            $session = $this->createMock(ISession::class);
            $session->expects($this->never())->method('get');
            $session->expects($this->never())->method('remove');
            $jobs = $this->createMock(IJobList::class);
            $argument = ['session_key' => $key, 'attempt' => 0];
            $jobs->expects($this->once())->method('add')->with(BackChannelLogoutRetryJob::class, $argument);
            $jobs->expects($this->never())->method('scheduleAfter');
            $jwt = $this->createMock(JwtGenerator::class);
            $jwt->expects($this->once())->method('generateLogoutTokenForIssuer')
                ->with(
                    self::callback(static fn (Client $rp): bool => (int)$rp->getId() === $clientId),
                    null,
                    'expired-browser',
                    self::ISSUER,
                )->willReturn('fixture-logout-token');
            $response = $this->createMock(IResponse::class);
            $response->method('getStatusCode')->willReturn(200);
            $http = $this->createMock(IClient::class);
            $http->expects($this->once())->method('post')->with(
                'https://rp.example.test/logout',
                self::callback(static fn (array $options): bool => $options['body'] === ['logout_token' => 'fixture-logout-token'] && $options['allow_redirects'] === false),
            )->willReturn($response);
            $httpService = $this->createMock(IClientService::class);
            $httpService->method('newClient')->willReturn($http);
            $request = $this->createMock(IRequest::class);
            $request->expects($this->never())->method('getServerHost');
            $service = new BackChannelLogoutService(
                $session,
                $this->createMock(ISecureRandom::class),
                $clients,
                $this->createMock(RecentSessionMapper::class),
                $jwt,
                $httpService,
                $request,
                $this->createMock(LoggerInterface::class),
                $jobs,
                $time,
                $mapper,
                $this->createMock(IURLGenerator::class),
            );
            $service->logoutUser($user);
            $service->retry($argument);
            // A repeated job must not deliver again or affect a different user.
            $service->retry($argument);
            self::assertNull($mapper->find($key));
            self::assertNotNull($mapper->find($otherKey));
            self::assertSame($live->getId(), $tokens->getById($live->getId())->getId());
        } finally {
            $tokens->deleteByUserAndClient($user, $clientId);
            $tokens->deleteByUserAndClient($other, $clientId);
            $mapper->deleteByUserId($user);
            $mapper->deleteByUserId($other);
            $clients->delete($client);
        }
    }

    private function insertGrant(AccessTokenMapper $tokens, int $clientId, string $user, string $sid, int $refreshed): AccessToken {
        $grant = new AccessToken();
        $grant->setClientId($clientId);
        $grant->setUserId($user);
        $grant->setScope('openid');
        $grant->setHashedCode(hash('sha512', random_bytes(16)));
        $grant->setAccessToken('fixture-' . bin2hex(random_bytes(16)));
        $grant->setCreated($refreshed);
        $grant->setRefreshed($refreshed);
        $grant->setExpiresAt($refreshed + 900);
        $grant->setNonce('');
        $grant->setResource('');
        $grant->setCodeChallenge('');
        $grant->setCodeChallengeMethod('');
        $grant->setSid($sid);
        return $tokens->insert($grant);
    }

}
