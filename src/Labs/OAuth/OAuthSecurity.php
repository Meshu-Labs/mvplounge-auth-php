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

    private static function base64Url(string $value): string {
        return rtrim(strtr(base64_encode($value), "+/", "-_"), "=");
    }
}
