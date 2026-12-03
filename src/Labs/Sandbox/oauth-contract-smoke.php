<?php

require_once __DIR__ . "/../../../vendor/autoload.php";

use MvpLounge\OAuth\OAuthIdentity;
use MvpLounge\OAuth\OAuthTokenSet;

$tokenSet = new OAuthTokenSet("test-access-token");
$identity = new OAuthIdentity("test-subject", "test@example.test");

echo "PASS: common OAuth contracts loaded.\n";
