<?php

namespace MvpLounge\OAuth;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;

final class OAuthIdTokenVerifier {
    public function __construct(private readonly ClientInterface $http) {
    }

    public function verify(
        #[\SensitiveParameter] string $token,
        string $jwksUrl,
        string $clientId,
        string $nonce,
        array $issuers,
        ?string $tenantId = null
    ): array {
        $uri = parse_url($jwksUrl);
        if ($token === "" || $clientId === "" || $nonce === "" || !$issuers
            || !filter_var($jwksUrl, FILTER_VALIDATE_URL) || !is_array($uri)
            || strtolower($uri["scheme"] ?? "") !== "https" || empty($uri["host"])
            || isset($uri["user"]) || isset($uri["pass"]) || isset($uri["fragment"])) {
            throw new OAuthAuthorizationException("Invalid identity verification context.");
        }
        try {
            $response = $this->http->request("GET", $jwksUrl, [
                "headers" => ["Accept" => "application/json"],
                "allow_redirects" => false,
                "http_errors" => false,
                "verify" => true,
                "timeout" => 15,
            ]);
        } catch (GuzzleException $error) {
            throw new OAuthAuthorizationException("Unable to retrieve identity signing keys.");
        }
        if ($response->getStatusCode() !== 200) {
            throw new OAuthAuthorizationException("Unable to retrieve identity signing keys.");
        }
        try {
            $stream = $response->getBody();
            $body = "";
            while (!$stream->eof()) {
                $chunk = $stream->read(8192);
                if ($chunk === "" || strlen($body) + strlen($chunk) > 1048576) {
                    throw new OAuthAuthorizationException("Invalid identity signing keys.");
                }
                $body .= $chunk;
            }
            $jwks = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
            if (!is_array($jwks) || !isset($jwks["keys"]) || !is_array($jwks["keys"])) {
                throw new OAuthAuthorizationException("Invalid identity signing keys.");
            }
            $keys = [];
            foreach ($jwks["keys"] as $key) {
                if (!is_array($key) || ($key["kty"] ?? null) !== "RSA"
                    || !isset($key["kid"]) || !is_string($key["kid"]) || $key["kid"] === ""
                    || (isset($key["alg"]) && $key["alg"] !== "RS256")
                    || (isset($key["use"]) && $key["use"] !== "sig")) {
                    continue;
                }
                if ($tenantId !== null) {
                    $keyIssuer = $key["issuer"] ?? null;
                    if (!is_string($keyIssuer)
                        || !in_array(str_replace("{tenantid}", $tenantId, $keyIssuer), $issuers, true)) {
                        continue;
                    }
                }
                if (isset($keys[$key["kid"]])) {
                    throw new OAuthAuthorizationException("Duplicate identity signing key.");
                }
                $key["alg"] = "RS256";
                $keys[$key["kid"]] = $key;
            }
            $claims = (array) JWT::decode($token, JWK::parseKeySet(["keys" => array_values($keys)], "RS256"));
        } catch (\JsonException | \DomainException | \UnexpectedValueException | \InvalidArgumentException $error) {
            throw new OAuthAuthorizationException("Invalid identity token.");
        }
        $audience = $claims["aud"] ?? null;
        $audiences = is_string($audience) ? [$audience] : $audience;
        if (!is_array($audiences) || !in_array($clientId, $audiences, true)
            || count(array_filter($audiences, "is_string")) !== count($audiences)
            || (count($audiences) > 1 && ($claims["azp"] ?? null) !== $clientId)
            || (isset($claims["azp"]) && $claims["azp"] !== $clientId)
            || !isset($claims["iss"]) || !is_string($claims["iss"]) || !in_array($claims["iss"], $issuers, true)
            || !isset($claims["sub"]) || !is_string($claims["sub"]) || $claims["sub"] === ""
            || !isset($claims["nonce"]) || !is_string($claims["nonce"]) || !hash_equals($nonce, $claims["nonce"])
            || !isset($claims["exp"], $claims["iat"]) || !is_int($claims["exp"]) || !is_int($claims["iat"])
            || $claims["exp"] <= time() || $claims["iat"] > time()
            || ($tenantId !== null && ($claims["tid"] ?? null) !== $tenantId)) {
            throw new OAuthAuthorizationException("Invalid identity token claims.");
        }
        return $claims;
    }
}
