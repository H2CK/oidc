<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 OIDC Identity Provider contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Tests\Unit\Listener;

use OCA\OIDCIdentityProvider\Listener\AddMissingIndicesListener;
use OCP\DB\Events\AddMissingIndicesEvent;
use OCP\EventDispatcher\Event;
use OCP\IDBConnection;
use PHPUnit\Framework\TestCase;

class AddMissingIndicesListenerTest extends TestCase {
    public function testRegistersLegacyTokenIndexOnSQLite(): void {
        $db = $this->createMock(IDBConnection::class);
        $db->method('getDatabaseProvider')->willReturn(IDBConnection::PLATFORM_SQLITE);
        $event = new AddMissingIndicesEvent();

        $listener = new AddMissingIndicesListener($db);
        $listener->handle($event);

        self::assertSame([[
            'tableName' => 'oidc_access_tokens',
            'indexName' => 'oidc_access_access_token_idx',
            'columns' => ['access_token'],
            'options' => [],
            'dropUnnamedIndex' => false,
            'uniqueIndex' => false,
        ]], $event->getMissingIndices());
    }

    public function testRegistersPrefixIndexOnMySQL(): void {
        $db = $this->createMock(IDBConnection::class);
        $db->method('getDatabaseProvider')->willReturn(IDBConnection::PLATFORM_MYSQL);
        $event = new AddMissingIndicesEvent();

        $listener = new AddMissingIndicesListener($db);
        $listener->handle($event);

        self::assertSame([[
            'tableName' => 'oidc_access_tokens',
            'indexName' => 'oidc_access_access_token_idx',
            'columns' => ['access_token'],
            'options' => ['lengths' => [191]],
            'dropUnnamedIndex' => false,
            'uniqueIndex' => false,
        ]], $event->getMissingIndices());
    }

    public function testDoesNotRegisterLegacyTokenIndexOnOracle(): void {
        $db = $this->createMock(IDBConnection::class);
        $db->method('getDatabaseProvider')->willReturn(IDBConnection::PLATFORM_ORACLE);
        $event = new AddMissingIndicesEvent();

        $listener = new AddMissingIndicesListener($db);
        $listener->handle($event);

        self::assertSame([], $event->getMissingIndices());
    }

    public function testIgnoresUnrelatedEvents(): void {
        $db = $this->createMock(IDBConnection::class);
        $db->expects($this->never())->method('getDatabaseProvider');

        $listener = new AddMissingIndicesListener($db);
        $listener->handle(new Event());
    }
}
