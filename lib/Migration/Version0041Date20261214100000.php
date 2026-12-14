<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 OIDC Identity Provider contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;
use OCP\IDBConnection;

class Version0041Date20261214100000 extends SimpleMigrationStep {
    public function __construct(
        private IDBConnection $db,
    ) {
    }

    public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
        $schema = $schemaClosure();
        if ($schema->hasTable('oidc_clients')) {
            $table = $schema->getTable('oidc_clients');
            if ($table->hasColumn('dcr')) {
                $table->getColumn('dcr')
                    ->setDefault(false)
                    ->setNotnull(false);
            }
            foreach (['tex_enabled', 'backchannel_logout_sess_req', 'frontchannel_logout_sess_req'] as $columnName) {
                if ($table->hasColumn($columnName)) {
                    $table->getColumn($columnName)->setNotnull(false);
                }
            }
        }
        if ($schema->hasTable('oidc_operation_locks')) {
            $table = $schema->getTable('oidc_operation_locks');
            if ($table->hasColumn('id')) {
                $table->getColumn('id')->setAutoincrement(
                    $this->db->getDatabaseProvider() === IDBConnection::PLATFORM_SQLITE
                );
            }
        }
        return $schema;
    }
}
