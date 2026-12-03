<?php

namespace MvpLounge\OAuth;

final class OAuthIdentity {
    public function __construct(
        public readonly string $subject,
        public readonly ?string $email = null,
        public readonly ?string $name = null,
        public readonly ?string $tenantId = null,
        public readonly array $claims = []
    ) {
        if ($subject === "") {
            throw new \InvalidArgumentException("A provider subject identifier is required.");
        }
    }
}
