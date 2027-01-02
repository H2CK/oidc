<?php

declare(strict_types=1);

/** SPDX-License-Identifier: AGPL-3.0-or-later */
namespace OCA\OIDCIdentityProvider\Tests\Unit\Service;

use OCA\OIDCIdentityProvider\BackgroundJob\BackChannelLogoutRetryJob;
use OCA\OIDCIdentityProvider\Db\BackChannelSessionMapper;
use OCA\OIDCIdentityProvider\Db\Client;
use OCA\OIDCIdentityProvider\Db\ClientMapper;
use OCA\OIDCIdentityProvider\Db\RecentSessionMapper;
use OCA\OIDCIdentityProvider\Service\BackChannelLogoutService;
use OCA\OIDCIdentityProvider\Util\JwtGenerator;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\IJobList;
use OCP\Http\Client\IClient;
use OCP\Http\Client\IClientService;
use OCP\Http\Client\IResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IURLGenerator;
use OCP\Security\ISecureRandom;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class AdministrativeBackChannelLogoutTest extends TestCase {
    private const ISSUER = 'https://op.example.test/cloud';

    private BackChannelSessionMapper $sessions;
    private ClientMapper $clients;
    private JwtGenerator $jwt;
    private IClient $http;
    private IJobList $jobs;
    private BackChannelLogoutService $service;

    protected function setUp(): void {
        $session = $this->createMock(ISession::class);
        $session->expects($this->never())->method('get');
        $session->expects($this->never())->method('set');
        $session->expects($this->never())->method('remove');
        $this->sessions = $this->createMock(BackChannelSessionMapper::class);
        $this->clients = $this->createMock(ClientMapper::class);
        $this->jwt = $this->createMock(JwtGenerator::class);
        $this->http = $this->createMock(IClient::class);
        $this->http->expects($this->never())->method('postAsync');
        $httpService = $this->createMock(IClientService::class);
        $httpService->method('newClient')->willReturn($this->http);
        $this->jobs = $this->createMock(IJobList::class);
        $time = $this->createMock(ITimeFactory::class);
        $time->method('getTime')->willReturn(1000);
        $request = $this->createMock(IRequest::class);
        $request->expects($this->never())->method('getServerHost');
        $request->expects($this->never())->method('getServerProtocol');
        $this->service = new BackChannelLogoutService(
            $session,
            $this->createMock(ISecureRandom::class),
            $this->clients,
            $this->createMock(RecentSessionMapper::class),
            $this->jwt,
            $httpService,
            $request,
            $this->createMock(LoggerInterface::class),
            $this->jobs,
            $time,
            $this->sessions,
            $this->createMock(IURLGenerator::class),
        );
    }

    private function row(int $clientId, string $sid): array {
        return [
            'session_key' => BackChannelSessionMapper::key($clientId, $sid, self::ISSUER),
            'client_id' => $clientId,
            'sid' => $sid,
            'issuer' => self::ISSUER,
        ];
    }

    private function argument(array $row, int $attempt = 0): array {
        return [
            'session_key' => $row['session_key'],
            'attempt' => $attempt,
        ];
    }

    private function client(int $id): Client {
        $client = new Client('', [], 'RS256', 'confidential', 'code', 'opaque', '', '', false, false, null, 'https://rp.example.test/logout', true);
        $client->setId($id);
        $client->setClientIdentifier('fixture-rp-' . $id);
        return $client;
    }

    public function testAllKnownSessionsAreQueuedWithoutUsingAdministratorSession(): void {
        $rows = [$this->row(1, 'browser-one'), $this->row(1, 'browser-two'), $this->row(2, 'browser-three')];
        $this->sessions->expects($this->once())->method('forUser')->with('disabled-user')->willReturn($rows);
        $this->clients->expects($this->never())->method('getClients');
        $this->http->expects($this->never())->method('post');
        $queued = [];
        $this->jobs->expects($this->exactly(3))->method('add')
            ->willReturnCallback(static function ($class, $argument) use (&$queued): void {
                self::assertSame(BackChannelLogoutRetryJob::class, $class);
                self::assertArrayNotHasKey('user_id', $argument);
                $queued[] = $argument;
            });
        $this->service->logoutUser('disabled-user');
        self::assertSame(array_map(fn ($row) => $this->argument($row), $rows), $queued);
    }

    public function testNoKnownSessionDoesNotNotifyUnrelatedClients(): void {
        $this->sessions->expects($this->once())->method('forUser')->with('never-logged-in')->willReturn([]);
        $this->jobs->expects($this->never())->method('add');
        $this->http->expects($this->never())->method('post');
        $this->clients->expects($this->never())->method('getClients');
        $this->service->logoutUser('never-logged-in');
    }

    public function testInitialJobUsesRecordedIssuerAndRetiresOnlyAcknowledgedSession(): void {
        $row = $this->row(7, 'old-browser');
        $client = $this->client(7);
        $this->sessions->expects($this->once())->method('find')->with($row['session_key'])->willReturn($row);
        $this->clients->expects($this->once())->method('getByUid')->with(7)->willReturn($client);
        $this->jwt->expects($this->once())->method('generateLogoutTokenForIssuer')->with($client, null, 'old-browser', self::ISSUER)->willReturn('fixture-marker');
        $response = $this->createMock(IResponse::class);
        $response->method('getStatusCode')->willReturn(204);
        $this->http->expects($this->once())->method('post')->willReturnCallback(static function ($uri, $options) use ($response) {
            self::assertSame('https://rp.example.test/logout', $uri);
            self::assertSame('fixture-marker', $options['body']['logout_token']);
            self::assertFalse($options['allow_redirects']);
            return $response;
        });
        $this->sessions->expects($this->once())->method('forget')->with($row['session_key']);
        $this->jobs->expects($this->never())->method('scheduleAfter');
        $this->service->retry($this->argument($row));
    }

    public function testTransientFailurePreservesExactCorrelationAndExistingRetryLimits(): void {
        $row = $this->row(7, 'old-browser');
        $client = $this->client(7);
        $this->sessions->expects($this->exactly(3))->method('find')->with($row['session_key'])->willReturn($row);
        $this->clients->method('getByUid')->willReturn($client);
        $this->jwt->expects($this->exactly(3))->method('generateLogoutTokenForIssuer')->with($client, null, 'old-browser', self::ISSUER)->willReturn('fixture-marker');
        $response = $this->createMock(IResponse::class);
        $response->method('getStatusCode')->willReturn(503);
        $this->http->expects($this->exactly(3))->method('post')->willReturn($response);
        $this->sessions->expects($this->never())->method('forget');
        $retries = [];
        $this->jobs->expects($this->exactly(2))->method('scheduleAfter')
            ->willReturnCallback(static function ($class, $when, $argument) use (&$retries): void {
                self::assertSame(BackChannelLogoutRetryJob::class, $class);
                $retries[] = [$when, $argument];
            });
        foreach ([0, 1, 2] as $attempt) {
            $this->service->retry($this->argument($row, $attempt));
        }
        self::assertSame([[1030, $this->argument($row, 1)], [1120, $this->argument($row, 2)]], $retries);
    }

    public function testFailureToQueueOneSessionDoesNotSuppressOtherClients(): void {
        $rows = [$this->row(1, 'browser-one'), $this->row(2, 'browser-two')];
        $this->sessions->expects($this->once())->method('forUser')->with('disabled-user')->willReturn($rows);
        $queued = [];
        $this->jobs->expects($this->exactly(2))->method('add')
            ->willReturnCallback(static function ($class, $argument) use (&$queued): void {
                $queued[] = $argument;
                if (count($queued) === 1) {
                    throw new \RuntimeException('temporary queue failure');
                }
            });
        $this->service->logoutUser('disabled-user');
        self::assertSame(array_map(fn ($row) => $this->argument($row), $rows), $queued);
    }

    public function testTemporarySessionLookupFailureRetriesTheSameKey(): void {
        $row = $this->row(7, 'old-browser');
        $this->sessions->expects($this->exactly(2))->method('find')->with($row['session_key'])
            ->willThrowException(new \RuntimeException('temporary database failure'));
        $this->clients->expects($this->never())->method('getByUid');
        $this->http->expects($this->never())->method('post');
        $this->jobs->expects($this->once())->method('scheduleAfter')
            ->with(BackChannelLogoutRetryJob::class, 1030, $this->argument($row, 1));
        $this->service->retry($this->argument($row));
        $this->service->retry($this->argument($row, 2));
    }

    public function testClientWithRemovedLogoutUriIsNotNotified(): void {
        $row = $this->row(7, 'old-browser');
        $client = $this->client(7);
        $client->setBackchannelLogoutUri('');
        $this->sessions->expects($this->once())->method('find')->with($row['session_key'])->willReturn($row);
        $this->clients->expects($this->once())->method('getByUid')->with(7)->willReturn($client);
        $this->http->expects($this->never())->method('post');
        $this->jwt->expects($this->never())->method('generateLogoutTokenForIssuer');
        $this->jobs->expects($this->never())->method('scheduleAfter');
        $this->service->retry($this->argument($row));
    }

    public static function missingOrMismatchedCorrelation(): array {
        return [
            'deleted or acknowledged' => [null],
            'different client' => [['client_id' => 8, 'sid' => 'old-browser', 'issuer' => self::ISSUER]],
            'different SID' => [['client_id' => 7, 'sid' => 'new-browser', 'issuer' => self::ISSUER]],
            'different issuer' => [['client_id' => 7, 'sid' => 'old-browser', 'issuer' => 'https://other.example.test']],
        ];
    }

    #[DataProvider('missingOrMismatchedCorrelation')]
    public function testStaleOrMismatchedJobDoesNotNotifyAnotherSession(?array $stored): void {
        $row = $this->row(7, 'old-browser');
        $this->sessions->expects($this->once())->method('find')->with($row['session_key'])->willReturn($stored);
        $this->clients->expects($this->never())->method('getByUid');
        $this->jwt->expects($this->never())->method('generateLogoutTokenForIssuer');
        $this->http->expects($this->never())->method('post');
        $this->sessions->expects($this->never())->method('forget');
        $this->service->retry($this->argument($row));
    }
}
