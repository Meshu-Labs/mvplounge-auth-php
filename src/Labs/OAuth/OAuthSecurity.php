<?php

namespace MvpLounge\OAuth;

final class OAuthSecurity {
    public static function createState(): string {
        return self::base64Url(random_bytes(32));
    }

    public static function verifyState(string $expected, string $received): bool {
        return $expected !== "" && $received !== "" && hash_equals($expected, $received);
    }

    public static function createPkcePair(): array {
        $verifier = self::base64Url(random_bytes(64));
        return [
            "verifier" => $verifier,
            "challenge" => self::pkceChallenge($verifier),
            "method" => "S256",
        ];
    }

    public static function pkceChallenge(string $verifier): string {
        if (!preg_match('/\A[A-Za-z0-9._~-]{43,128}\z/D', $verifier)) {
            throw new \InvalidArgumentException("Invalid PKCE verifier.");
        }

        return self::base64Url(hash("sha256", $verifier, true));
    }

    public static function validateAuthorizationRequest(
        string $clientId,
        string $redirectUri,
        array $scopes,
        string $state,
        array $pkce,
        array $context
    ): void {
        if (trim($clientId) === "" || $clientId !== trim($clientId)) {
            throw new \InvalidArgumentException("A client ID is required.");
        }
        self::validateRedirectUri($redirectUri);
        if (!$scopes || !in_array("openid", $scopes, true)) {
            throw new \InvalidArgumentException("OpenID scope is required.");
        }
        foreach ($scopes as $scope) {
            if (!is_string($scope) || !preg_match('/\A[\x21\x23-\x5b\x5d-\x7e]+\z/D', $scope)) {
                throw new \InvalidArgumentException("Invalid OAuth scope.");
            }
        }
        if (!preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $state)
            || !isset($context["nonce"]) || !is_string($context["nonce"])
            || !preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $context["nonce"])
            || hash_equals($state, $context["nonce"])) {
            throw new \InvalidArgumentException("Valid OAuth state and OpenID nonce are required.");
        }
        if (($pkce["method"] ?? null) !== "S256"
            || !isset($pkce["challenge"]) || !is_string($pkce["challenge"])
            || !preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $pkce["challenge"])
            || (isset($pkce["verifier"]) && (!is_string($pkce["verifier"])
                || !hash_equals(self::pkceChallenge($pkce["verifier"]), $pkce["challenge"])))) {
            throw new \InvalidArgumentException("A valid PKCE S256 challenge is required.");
        }
    }

    public static function validateRedirectUri(string $redirectUri): void {
        $uri = parse_url($redirectUri);
        $scheme = is_array($uri) ? strtolower($uri["scheme"] ?? "") : "";
        $host = is_array($uri) ? strtolower($uri["host"] ?? "") : "";
        if (!filter_var($redirectUri, FILTER_VALIDATE_URL) || !$host
            || isset($uri["user"]) || isset($uri["pass"]) || isset($uri["fragment"])
            || ($scheme !== "https" && !($scheme === "http"
                && in_array($host, ["localhost", "127.0.0.1", "[::1]"], true)))) {
            throw new \InvalidArgumentException("The redirect URI must use HTTPS or a loopback HTTP address.");
        }
    }

    private static function base64Url(string $value): string {
        return rtrim(strtr(base64_encode($value), "+/", "-_"), "=");
    }
}
