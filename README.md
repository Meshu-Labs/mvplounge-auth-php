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
- `OAuthTokenClient`: authorization-code exchange with server-supplied state and PKCE validation
- `OAuthIdTokenVerifier`: signature and standard claim validation using trusted provider keys

Provider packages should implement `OAuthProviderInterface` and preserve these common token and identity types.

Generate state and nonce independently with `OAuthSecurity::createState()`. Store both and the PKCE verifier server-side, bound to the initiating browser session, provider, redirect URI and purpose, and consume them once on callback. Reject missing or mismatched state before exchanging a code, and validate the nonce in a cryptographically verified ID token before accepting an identity. `OAuthSecurity::verifyState` compares values but does not manage or consume session state. The PKCE pair contains `verifier`, `challenge`, and `method` (`S256`); keep the verifier secret and send only the challenge during authorization.

`OAuthSecurity::validateAuthorizationRequest` checks request shape, HTTPS (or loopback HTTP), state, nonce and PKCE S256. Shape validation cannot establish randomness, ownership of a redirect URI, callback binding, or identity. These primitives alone do not validate tokens, identities, or provider responses.

The host must pass the original server-side state as `expected_state` and the original PKCE `verifier` to code exchange, then the original `nonce` to identity verification. Bind and consume these values atomically for each callback; the library does not manage sessions, callback replay, or redirect configuration. The verifier's JWKS URL and expected issuer must be supplied by trusted provider code, never by a token or a user. An exchanged token is not an authenticated identity until signature and claims have been verified. HTTP client and JWT dependencies must be installed via Composer.

## Composer

```bash
composer require mvplounge/auth
```
