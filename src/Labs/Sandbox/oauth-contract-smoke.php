<?php

require_once __DIR__ . "/../OAuth/OAuthIdentity.php";
require_once __DIR__ . "/../OAuth/OAuthTokenSet.php";
require_once __DIR__ . "/../OAuth/OAuthSecurity.php";

use MvpLounge\OAuth\OAuthIdentity;
use MvpLounge\OAuth\OAuthSecurity;
use MvpLounge\OAuth\OAuthTokenSet;

$tokenSet = new OAuthTokenSet("test-access-token");
$identity = new OAuthIdentity("test-subject", "test@example.test");

$state = OAuthSecurity::createState();
$otherState = OAuthSecurity::createState();
if (!preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $state)
    || $state === $otherState
    || !OAuthSecurity::verifyState($state, $state)
    || OAuthSecurity::verifyState("", "")
    || OAuthSecurity::verifyState($state, $otherState)) {
    throw new RuntimeException("OAuth state validation failed.");
}

$pair = OAuthSecurity::createPkcePair();
if (strlen($pair["verifier"]) !== 86 || $pair["method"] !== "S256"
    || $pair["challenge"] !== OAuthSecurity::pkceChallenge($pair["verifier"])
    || OAuthSecurity::pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        !== "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") {
    throw new RuntimeException("PKCE S256 validation failed.");
}
foreach (["short", str_repeat("a", 129), str_repeat("a", 42) . "/"] as $invalid) {
    try {
        OAuthSecurity::pkceChallenge($invalid);
        throw new RuntimeException("Invalid PKCE verifier was accepted.");
    } catch (InvalidArgumentException $expected) {
    }
}

$nonce = OAuthSecurity::createState();
$valid = ["client", "https://example.test/callback", ["openid", "email"], $state, $pair, ["nonce" => $nonce]];
OAuthSecurity::validateAuthorizationRequest(...$valid);
OAuthSecurity::validateAuthorizationRequest("client", "http://127.0.0.1:8080/callback", ["openid"], $state, $pair, ["nonce" => $nonce]);
$badPair = $pair;
$badPair["challenge"] = str_repeat("a", 43);
foreach ([
    ["", $valid[1], $valid[2], $state, $pair, $valid[5]],
    ["client", "http://example.test/callback", $valid[2], $state, $pair, $valid[5]],
    ["client", "https://example.test/callback#fragment", $valid[2], $state, $pair, $valid[5]],
    ["client", "https://user@example.test/callback", $valid[2], $state, $pair, $valid[5]],
    ["client", $valid[1], ["email"], $state, $pair, $valid[5]],
    ["client", $valid[1], ["openid", "bad scope"], $state, $pair, $valid[5]],
    ["client", $valid[1], $valid[2], "", $pair, $valid[5]],
    ["client", $valid[1], $valid[2], $state, [], $valid[5]],
    ["client", $valid[1], $valid[2], $state, $badPair, $valid[5]],
    ["client", $valid[1], $valid[2], $state, $pair, []],
    ["client", $valid[1], $valid[2], $state, $pair, ["nonce" => $state]],
] as $invalid) {
    try {
        OAuthSecurity::validateAuthorizationRequest(...$invalid);
        throw new RuntimeException("Invalid authorization request was accepted.");
    } catch (InvalidArgumentException $expected) {
    }
}

echo "PASS: common OAuth contracts and security primitives.\n";
