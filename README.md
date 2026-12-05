# mvplounge-auth-php

Provider-neutral OAuth and authorization contracts for MVP Lounge PHP packages.

## Namespace

- `MvpLounge\OAuth`
- Source: `src/Labs/OAuth/`

## Contracts

- `OAuthProviderInterface`
- `OAuthTokenSet`
- `OAuthIdentity`
- `OAuthAuthorizationException`
- `OAuthSecurity`: cryptographically random state and PKCE S256 generation, state comparison, and PKCE challenge derivation

Provider packages should implement `OAuthProviderInterface` and preserve these common token and identity types.

Authorization state and the PKCE verifier must be stored server-side, bound to the initiating browser session, provider, redirect URI and purpose, and consumed once on callback. Reject missing or mismatched state before exchanging a code. `OAuthSecurity::verifyState` compares values but does not manage or consume session state. The PKCE pair contains `verifier`, `challenge`, and `method` (`S256`); keep the verifier secret and send only the challenge during authorization. These primitives alone do not validate tokens, identities, or provider responses.

## Composer

```bash
composer require mvplounge/auth
```
