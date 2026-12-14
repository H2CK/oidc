<?php

declare(strict_types=1);

/** SPDX-License-Identifier: AGPL-3.0-or-later */
namespace OCA\OIDCIdentityProvider\Tests\Unit\Service;

use OCA\OIDCIdentityProvider\Service\ClaimPolicyService;
use OCP\Accounts\IAccount;
use OCP\Accounts\IAccountManager;
use OCP\Accounts\IAccountProperty;
use OCP\Accounts\IAccountPropertyCollection;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class EmailProofTest extends TestCase {
    #[DataProvider('proofs')]
    public function testVerificationBelongsToReleasedAddress(string $address, string $lookup, ?string $confirmed, string $local, bool $expected): void {
        $selected = $this->createMock(IAccountProperty::class);
        $selected->method('getValue')->willReturn($address);
        $selected->method('getVerified')->willReturn($lookup);
        $entry = $this->createMock(IAccountProperty::class);
        $entry->method('getValue')->willReturn($confirmed ?? '');
        $entry->method('getLocallyVerified')->willReturn($local);
        $collection = $this->createMock(IAccountPropertyCollection::class);
        $collection->method('getPropertyByValue')->willReturnCallback(static fn (string $value): ?IAccountProperty => $confirmed !== null && $value === $confirmed ? $entry : null);
        $account = $this->createMock(IAccount::class);
        $account->method('getPropertyCollection')->with(IAccountManager::COLLECTION_EMAIL)->willReturn($collection);
        self::assertSame($expected, ClaimPolicyService::isEmailVerified($account, $selected));
    }

    public static function proofs(): array {
        $yes = IAccountManager::VERIFIED;
        $no = IAccountManager::NOT_VERIFIED;
        $pending = IAccountManager::VERIFICATION_IN_PROGRESS;
        return [
            'exact local proof' => ['a@example.test', $no, 'a@example.test', $yes, true],
            'prior lookup proof' => ['a@example.test', $yes, null, $no, true],
            'pending' => ['a@example.test', $no, 'a@example.test', $pending, false],
            'not verified' => ['a@example.test', $no, 'a@example.test', $no, false],
            'other address' => ['a@example.test', $no, 'b@example.test', $yes, false],
            'no collection entry' => ['a@example.test', $no, null, $no, false],
            'case mismatch' => ['a@example.test', $no, 'A@example.test', $yes, false],
            'empty address' => ['', $no, '', $yes, false],
        ];
    }
}
