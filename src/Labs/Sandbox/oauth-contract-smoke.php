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

echo "PASS: common OAuth contracts and security primitives.\n";
