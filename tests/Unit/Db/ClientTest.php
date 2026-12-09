<?php

declare(strict_types=1);

namespace OCA\OIDCIdentityProvider\Tests\Unit\Db;

use OCA\OIDCIdentityProvider\Db\Client;
use PHPUnit\Framework\TestCase;

class ClientTest extends TestCase
{
    public function testNullAllowedScopesFromDatabaseReadAsEmpty(): void
    {
        $client = Client::fromRow(['id' => 1, 'allowed_scopes' => null]);

        $this->assertSame('', $client->getAllowedScopes());
    }

    public function testAllowedScopesAreReturnedUnchanged(): void
    {
        $client = Client::fromRow(['id' => 1, 'allowed_scopes' => 'openid profile']);

        $this->assertSame('openid profile', $client->getAllowedScopes());
    }
}
