<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 OIDC Identity Provider contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
namespace OCA\OIDCIdentityProvider\Db;

use OCP\IDBConnection;

/**
 * RP sessions can outlive their access/refresh tokens. Keep only the
 * correlation needed to deliver a SID-bound logout, never grant credentials.
 */
class BackChannelSessionMapper {
    public function __construct(private IDBConnection $db) {
    }

    public static function key(int $clientId, string $sid, string $issuer): string {
        return hash('sha256', json_encode([$clientId, $sid, $issuer], JSON_THROW_ON_ERROR));
    }

    public function remember(string $userId, int $clientId, string $sid, string $issuer): void {
        if ($userId === '' || $clientId <= 0 || $sid === '' || $issuer === '') {
            throw new \InvalidArgumentException('Incomplete OIDC logout session correlation.');
        }

        $key = self::key($clientId, $sid, $issuer);
        $userHash = hash('sha256', $userId);
        $existing = $this->find($key);
        if ($existing === null) {
            // The key also makes comparisons independent of database collation.
            // A competing insertion cannot replace another user's correlation.
            $this->db->setValues('oidc_logout_sessions', [
                'session_key' => $key,
                'user_hash' => $userHash,
            ], [
                'client_id' => $clientId,
                'sid' => $sid,
                'issuer' => $issuer,
            ]);
            $existing = $this->find($key);
        }
        if ($existing === null || $existing['user_hash'] !== $userHash) {
            throw new \RuntimeException('Could not establish OIDC logout session correlation.');
        }
    }

    /** @return array<string, mixed>|null */
    public function find(string $key): ?array {
        $qb = $this->db->getQueryBuilder();
        $qb->select('session_key', 'user_hash', 'client_id', 'sid', 'issuer')
            ->from('oidc_logout_sessions')
            ->where($qb->expr()->eq('session_key', $qb->createNamedParameter($key)));
        $result = $qb->executeQuery();
        try {
            $row = $result->fetchAssociative();
            return $row === false ? null : $row;
        } finally {
            $result->closeCursor();
        }
    }

    /** @return iterable<array<string, mixed>> */
    public function forUser(string $userId): iterable {
        if ($userId === '') {
            return;
        }
        $after = '';
        do {
            $qb = $this->db->getQueryBuilder();
            $qb->select('session_key', 'client_id', 'sid')
                ->from('oidc_logout_sessions')
                ->where($qb->expr()->eq('user_hash', $qb->createNamedParameter(hash('sha256', $userId))))
                ->andWhere($qb->expr()->gt('session_key', $qb->createNamedParameter($after)))
                ->orderBy('session_key', 'ASC')
                ->setMaxResults(100);
            $result = $qb->executeQuery();
            try {
                $rows = $result->fetchAllAssociative();
            } finally {
                $result->closeCursor();
            }
            foreach ($rows as $row) {
                $after = $row['session_key'];
                yield $row;
            }
        } while (count($rows) === 100);
    }

    public function forget(string $key): void {
        $qb = $this->db->getQueryBuilder();
        $qb->delete('oidc_logout_sessions')
            ->where($qb->expr()->eq('session_key', $qb->createNamedParameter($key)))
            ->executeStatement();
    }

    public function deleteByUserId(string $userId): void {
        if ($userId === '') {
            return;
        }
        $qb = $this->db->getQueryBuilder();
        $qb->delete('oidc_logout_sessions')
            ->where($qb->expr()->eq('user_hash', $qb->createNamedParameter(hash('sha256', $userId))))
            ->executeStatement();
    }
}
