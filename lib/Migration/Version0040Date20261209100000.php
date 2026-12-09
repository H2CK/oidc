<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 OIDC Identity Provider contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Migration;

use Closure;
use Doctrine\DBAL\Types\Type;
use OCP\DB\ISchemaWrapper;
use OCP\DB\Types;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

/**
 * Store space-delimited scope lists as TEXT instead of VARCHAR(512).
 *
 * Clients with many fine-grained scopes exceed 512 characters, and wide
 * utf8mb4 VARCHAR columns count fully against MySQL's 65,535-byte row limit.
 * The accepted length is bounded in code by Application::MAX_SCOPE_LENGTH.
 */
class Version0040Date20261209100000 extends SimpleMigrationStep {
    private const COLUMNS = [
        'oidc_clients' => ['allowed_scopes'],
        'oidc_access_tokens' => ['scope'],
        'oidc_refresh_tokens' => ['scope'],
        'oidc_user_consents' => ['scopes_granted', 'scopes_requested'],
        'oidc_device_codes' => ['scope'],
        'oidc_group_scopes' => ['scopes'],
    ];

    public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
        /** @var ISchemaWrapper $schema */
        $schema = $schemaClosure();
        foreach (self::COLUMNS as $tableName => $columns) {
            if (!$schema->hasTable($tableName)) {
                continue;
            }
            $table = $schema->getTable($tableName);
            foreach ($columns as $columnName) {
                if (!$table->hasColumn($columnName)) {
                    continue;
                }
                // Same conversion as access_token in Version0012; notnull is kept,
                // and TEXT cannot carry a default on MySQL.
                $table->getColumn($columnName)
                    ->setType(Type::getType(Types::TEXT))
                    ->setLength(65535)
                    ->setDefault(null);
            }
        }
        return $schema;
    }
}
