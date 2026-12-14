<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 OIDC Identity Provider contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Listener;

use OCP\DB\Events\AddMissingIndicesEvent;
use OCP\EventDispatcher\Event;
use OCP\EventDispatcher\IEventListener;
use OCP\IDBConnection;

/**
 * @template-implements IEventListener<Event|AddMissingIndicesEvent>
 */
class AddMissingIndicesListener implements IEventListener {
    public function __construct(
        private IDBConnection $db,
    ) {
    }

    public function handle(Event $event): void {
        if (!$event instanceof AddMissingIndicesEvent) {
            return;
        }
        $provider = $this->db->getDatabaseProvider();
        if (\in_array($provider, [IDBConnection::PLATFORM_SQLITE, IDBConnection::PLATFORM_POSTGRES], true)) {
            $event->addMissingIndex('oidc_access_tokens', 'oidc_access_access_token_idx', ['access_token']);
        } elseif (\in_array($provider, [IDBConnection::PLATFORM_MYSQL, IDBConnection::PLATFORM_MARIADB], true)) {
            $event->addMissingIndex(
                'oidc_access_tokens',
                'oidc_access_access_token_idx',
                ['access_token'],
                ['lengths' => [191]]
            );
        }
    }
}
