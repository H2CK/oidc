<?php

declare(strict_types=1);
/**
 * SPDX-FileCopyrightText: 2025 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\OIDCIdentityProvider\Event;

use OCP\EventDispatcher\Event;

/**
 * This event is emitted by other apps that want to validate a token.
 * Calls without an expected audience remain temporarily compatible and are deprecated until 2.7.x.
 */
class TokenValidationRequestEvent extends Event {

    private ?bool $isValid = null;
    private ?string $userId = null;

    public function __construct(
        private string $token,
        private ?string $expectedAudience = null,
    ) {
        parent::__construct();
    }

    public function getToken(): string {
        return $this->token;
    }

    public function getExpectedAudience(): ?string {
        return $this->expectedAudience;
    }

    public function getIsValid(): ?bool {
        return $this->isValid;
    }

    public function setIsValid(bool $isValid): void {
        $this->isValid = $isValid;
    }

    public function getUserId(): ?string {
        return $this->userId;
    }

    public function setUserId(string $userId): void {
        $this->userId = $userId;
    }
}
