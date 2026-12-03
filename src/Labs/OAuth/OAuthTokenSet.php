<?php

namespace MvpLounge\OAuth;

final class OAuthTokenSet {
    public function __construct(
        public readonly string $accessToken,
        public readonly ?string $refreshToken = null,
        public readonly ?string $idToken = null,
        public readonly ?int $expiresAt = null,
        public readonly array $scopes = [],
        public readonly array $metadata = []
    ) {
        if ($accessToken === "") {
            throw new \InvalidArgumentException("An access token is required.");
        }
    }
}
