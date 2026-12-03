<?php

namespace MvpLounge\OAuth;

interface OAuthProviderInterface {
    public function createAuthorizationState(): string;
    public function createPkcePair(): array;
    public function getAuthorizationUrl(string $state, array $pkce = [], array $context = []): string;
    public function exchangeAuthorizationCode(string $code, string $state, array $context = []): OAuthTokenSet;
    public function refreshAccessToken(string $refreshToken, array $context = []): OAuthTokenSet;
    public function revokeAccess(string $token, array $context = []): bool;
    public function getAuthenticatedIdentity(OAuthTokenSet $tokenSet, array $context = []): OAuthIdentity;
    public function getPermissionClaims(OAuthTokenSet $tokenSet, array $context = []): array;
}
