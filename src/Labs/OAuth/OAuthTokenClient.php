<?php

namespace MvpLounge\OAuth;

use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;

final class OAuthTokenClient {
    public function __construct(private readonly ClientInterface $http) {
    }

    public function exchange(
        string $endpoint,
        string $clientId,
        #[\SensitiveParameter] string $clientSecret,
        string $redirectUri,
        #[\SensitiveParameter] string $code,
        string $state,
        array $context,
        array $extra = []
    ): OAuthTokenSet {
        $expectedState = $context["expected_state"] ?? null;
        $verifier = $context["verifier"] ?? null;
        $uri = parse_url($endpoint);
        if (!filter_var($endpoint, FILTER_VALIDATE_URL) || !is_array($uri)
            || strtolower($uri["scheme"] ?? "") !== "https" || empty($uri["host"])
            || isset($uri["user"]) || isset($uri["pass"]) || isset($uri["fragment"])
            || !is_string($expectedState) || !OAuthSecurity::verifyState($expectedState, $state)
            || !is_string($verifier) || $code === "" || $clientId === "" || $clientSecret === "") {
            throw new OAuthAuthorizationException("Invalid authorization callback.");
        }
        try {
            OAuthSecurity::pkceChallenge($verifier);
        } catch (\InvalidArgumentException $error) {
            throw new OAuthAuthorizationException("Invalid authorization callback.", 0, $error);
        }
        $payload = array_merge($extra, [
            "grant_type" => "authorization_code",
            "client_id" => $clientId,
            "client_secret" => $clientSecret,
            "redirect_uri" => $redirectUri,
            "code" => $code,
            "code_verifier" => $verifier,
        ]);
        try {
            $response = $this->http->request("POST", $endpoint, [
                "form_params" => $payload,
                "headers" => ["Accept" => "application/json"],
                "allow_redirects" => false,
                "http_errors" => false,
                "verify" => true,
                "timeout" => 15,
            ]);
        } catch (GuzzleException $error) {
            throw new OAuthAuthorizationException("Unable to contact the OAuth token endpoint.");
        }
        if ($response->getStatusCode() !== 200) {
            throw new OAuthAuthorizationException("OAuth token exchange failed.");
        }
        try {
            $data = json_decode((string) $response->getBody(), true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException $error) {
            throw new OAuthAuthorizationException("OAuth token endpoint returned an invalid response.");
        }
        if (!is_array($data) || !isset($data["access_token"], $data["id_token"], $data["token_type"])
            || !is_string($data["access_token"]) || $data["access_token"] === ""
            || !is_string($data["id_token"]) || $data["id_token"] === ""
            || !is_string($data["token_type"]) || strcasecmp($data["token_type"], "Bearer") !== 0
            || (isset($data["refresh_token"]) && (!is_string($data["refresh_token"]) || $data["refresh_token"] === ""))
            || (isset($data["expires_in"]) && (!is_int($data["expires_in"]) || $data["expires_in"] <= 0
                || $data["expires_in"] > PHP_INT_MAX - time()))
            || (isset($data["scope"]) && !is_string($data["scope"]))) {
            throw new OAuthAuthorizationException("OAuth token endpoint returned an invalid response.");
        }
        return new OAuthTokenSet(
            $data["access_token"],
            $data["refresh_token"] ?? null,
            $data["id_token"],
            isset($data["expires_in"]) ? time() + $data["expires_in"] : null,
            isset($data["scope"]) ? array_values(array_filter(explode(" ", $data["scope"]), "strlen")) : []
        );
    }
}
