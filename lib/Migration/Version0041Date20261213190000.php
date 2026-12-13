<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 OIDC Identity Provider contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\DB\Types;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

/** Persist RP session correlation independently of token expiry. */
class Version0041Date20261213190000 extends SimpleMigrationStep {
    public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
        $schema = $schemaClosure();
        if ($schema->hasTable('oidc_logout_sessions')) {
            return $schema;
        }
        $table = $schema->createTable('oidc_logout_sessions');
        $table->addColumn('session_key', Types::STRING, ['notnull' => true, 'length' => 64]);
        $table->addColumn('user_hash', Types::STRING, ['notnull' => true, 'length' => 64]);
        $table->addColumn('client_id', Types::INTEGER, ['notnull' => true, 'unsigned' => true]);
        $table->addColumn('sid', Types::STRING, ['notnull' => true, 'length' => 64]);
        $table->addColumn('issuer', Types::STRING, ['notnull' => true, 'length' => 2000]);
        $table->setPrimaryKey(['session_key']);
        $table->addIndex(['user_hash', 'session_key'], 'oidc_lgs_user_idx');
        $table->addIndex(['client_id'], 'oidc_lgs_client_idx');
        $table->addForeignKeyConstraint(
            $schema->getTable('oidc_clients'),
            ['client_id'],
            ['id'],
            ['onDelete' => 'CASCADE'],
            'oidc_lgs_client_fk'
        );
        return $schema;
    }
}
