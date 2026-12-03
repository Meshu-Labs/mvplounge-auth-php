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

Provider packages should implement `OAuthProviderInterface` and preserve these common token and identity types.

## Composer

```bash
composer require mvplounge/auth
```
