# Features

This page lists what the server supports, for people who test a client or try Authlib.
The other pages of `docs/` show how to use each feature.

The web interface has five sections:

- **Server**: the published metadata, the grants, the response types and modes, the client authentication methods, PKCE, the token lifetimes, the scopes, the ID token and UserInfo algorithms, the subject types and the request object settings. The defaults follow RFC 9700.
- **Keys**: the keys that sign the ID tokens and the UserInfo responses, one active key per algorithm. A rotation creates a new active key. The old key stays in the JWKS until it is deleted, so clients can still verify the tokens it signed.
- **Clients**: create and edit the clients by hand, and see the clients that registered themselves. A client can have keys, as a key set or a key set URL. The form marks the values that the server does not support.
- **Personas**: the users of the server. The server checks no password: at the authorization endpoint, pick the persona to act as. Each persona has the standard claims of OpenID Connect. The persona page lists the consents of the persona, and revokes them.
- **Snapshot**: export the configuration, the personas, the clients and the signing keys to a JSON file, and import such a file. The file holds the client secrets and the private keys: keep it private.

The [command line](command-line.md) does the same.

The server supports these grants and endpoints:

- Authorization code grant, with PKCE (RFC 7636).
  Authorization errors redirect to the client with HTTP 303.
  An error that cannot go to the client, such as an unknown client or an unregistered redirect URI, shows an error page instead (RFC 6749 §4.1.2.1).
- Implicit grant, off by default.
- Resource owner password credentials grant, off by default.
- Client credentials grant.
- Refresh token grant.
  With rotation, the reuse of an old refresh token revokes all the tokens of its authorization (RFC 9700 §4.14.2).
  A code or a refresh token used by two simultaneous requests gives a token to only one of them.
- Token revocation (RFC 7009).
  Revoking a refresh token also revokes the tokens of its authorization (RFC 7009 §2.1).
- Dynamic client registration (RFC 7591) and client configuration (RFC 7592), at `/oauth/register`.
- Client authentication with `client_secret_basic`, `client_secret_post`, `private_key_jwt` and `client_secret_jwt` (RFC 7523 §2.2, OpenID Connect Core §9), and public clients with `none`.
- Authorization server metadata (RFC 8414), at `/.well-known/oauth-authorization-server`.
- Authorization server issuer identification (RFC 9207): the authorization responses, errors included, hold the `iss` parameter. **Send the issuer in the authorization responses**, in **Server**, turns it off. It is on by default.
- A protected resource, `/api/resource`, that returns the scope, the client ID and the `sub` of the persona of the access token.

The **Server** page sets the response types and the response modes:

- **Response types**: each response type needs its grant types. `code` needs `authorization_code`, `token` needs `implicit`, and the hybrid types such as `code id_token` need both. The types other than `code` and `token` need `openid` in the scopes.
- **Response modes**: `query`, `fragment` and `form_post`. Each response type needs its default mode: `query` for `code`, `fragment` for the others.

OpenID Connect is on when the scopes of the server hold `openid`, as in the default configuration.
The server then supports:

- ID tokens in the authorization code flow, signed with RS256, PS256, ES256 or Ed25519.
  A client can ask for unsigned ID tokens (`alg` `none`): the server must list `none` in **ID token signing algorithms**, and the client sets **ID token signing algorithm** to `none`. The default configuration lists RS256 only.
- The UserInfo endpoint, at `/oauth/userinfo`.
  It answers in JSON.
  A client that sets **UserInfo signing algorithm** gets a signed JWT instead (OIDC Core §5.3.2).
  The default configuration lists RS256.
- Discovery, at `/.well-known/openid-configuration`, and the public keys at `/oauth/jwks`.
- The `prompt`, `max_age`, `login_hint`, `ui_locales` and `acr_values` parameters.
  `login_hint` preselects a persona, and `ui_locales` sets the language of the persona and consent pages.
  The server accepts any `acr` value: the ID token holds the first requested value.
- A default `max_age` for each client.
- The `claims` parameter. The consent page lists the claims that the scopes do not give.
- Request objects in the `request` parameter (RFC 9101), unsigned (`alg` `none`) or signed with RS256, PS256, ES256, Ed25519 or HS256.
  A client verifies a signed object with its keys. HS256 uses the client secret, so a public client cannot send one.
- Request objects by reference, in the `request_uri` parameter (RFC 9101 §5.2). This is off by default.
- Pairwise subject identifiers (OIDC Core §8.1), for the clients that ask for them. The default configuration lists `public` only.
- The `offline_access` scope, as any other scope: it is published when the **Scopes** setting holds it. The server does not apply OIDC Core §11 to it: the scope changes neither the consent nor the refresh tokens.
- Registration of the OpenID Connect client metadata (OpenID Connect Registration).
- OpenID Connect RP-Initiated Logout, with a confirmation page when the request has no valid ID token hint, or one for another persona.
- OpenID Connect Back-Channel Logout, with the session ID (`sid`) in the ID tokens and the logout tokens.
- The client logo and links (`logo_uri`, `client_uri`, `policy_uri`, `tos_uri`) on the persona and consent pages. Only `http` and `https` URLs show.
