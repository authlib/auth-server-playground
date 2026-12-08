# Auth Server Playground

An OAuth 2.0 and OpenID Connect authorization server built with [Authlib](https://authlib.org/), configured from a web interface.
Run it to test and debug an OAuth 2.0 or OpenID Connect client, or to try the server features of Authlib.
For a client to test an authorization server, see [Auth Client Playground](https://github.com/authlib/auth-client-playground).

This page explains how to run, try and configure the server.
It assumes basic knowledge of OAuth 2.0 and OpenID Connect.
It does not explain how to build a server with Authlib: for that, read the [Authlib documentation](https://docs.authlib.org/) and the [example OAuth 2.0 server](https://github.com/authlib/example-oauth2-server).

## Features

The web interface has five sections:

- **Server**: the published metadata, the grants, the response types and modes, the client authentication methods, PKCE, the token lifetimes, the scopes, the ID token and UserInfo algorithms, the subject types and the request object settings. The defaults follow RFC 9700.
- **Keys**: the keys that sign the ID tokens and the UserInfo responses, one active key per algorithm. A rotation creates a new active key. The old key stays in the JWKS until it is deleted, so clients can still verify the tokens it signed.
- **Clients**: create and edit the clients by hand, and see the clients that registered themselves. A client can have keys, as a key set or a key set URL. The form marks the values that the server does not support.
- **Personas**: the users of the server. The server checks no password: at the authorization endpoint, pick the persona to act as. Each persona has the standard claims of OpenID Connect. The persona page lists the consents of the persona, and revokes them.
- **Snapshot**: export the configuration, the personas, the clients and the signing keys to a JSON file, and import such a file. The file holds the client secrets and the private keys: keep it private.

The server supports these grants and endpoints:

- Authorization code grant, with PKCE (RFC 7636).
  Authorization errors redirect to the client with HTTP 303.
- Implicit grant, off by default.
- Resource owner password credentials grant, off by default.
- Client credentials grant.
- Refresh token grant.
- Token revocation (RFC 7009).
- Dynamic client registration (RFC 7591) and client configuration (RFC 7592), at `/oauth/register`.
- Client authentication with `client_secret_basic`, `client_secret_post`, `private_key_jwt` and `client_secret_jwt` (RFC 7523 §2.2, OpenID Connect Core §9), and public clients with `none`.
- Authorization server metadata (RFC 8414), at `/.well-known/oauth-authorization-server`.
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

## Run the server

Run the server from the source code with [uv](https://docs.astral.sh/uv/):

```console
$ uv run auth-server-playground
 * Serving Flask app 'auth_server_playground'
 * Debug mode: off
WARNING: This is a development server. Do not use it in a production deployment. Use a production WSGI server instead.
 * Running on http://127.0.0.1:3000
Press CTRL+C to quit
```

Open `http://127.0.0.1:3000/` to reach the web interface.
The server stores its data in a SQLite database in the Flask instance folder.
At start, the server creates the missing tables, but it does not change the existing ones.
After an update that changes a table, remove the database: the server creates a new one.
An update can also add keys to the configuration document, and the server does not migrate a stored one.
So remove the database after such an update too.

Run the server with Docker:

```bash
docker build -t auth-server-playground .
docker run -p 3000:3000 -v auth-server-playground:/data auth-server-playground
```

The container stores the database in `/data`.
The volume keeps the data when the container is removed.

## Try the client credentials grant

The default configuration enables the authorization code, refresh token and client credentials grants.
The client credentials grant needs no persona, so it is the shortest way to get a token.
Create a client in the web interface:

1. Open **Clients**, then **New client**.
2. Set **Client ID** to `demo`.
3. Check `client_credentials` in **Grant types**.
4. Set **Scopes** to `profile`.
5. Keep `client_secret_basic` as the **Authentication method**.
6. Click **Save**. The client page shows the client secret.

Request a token, with `<SECRET>` replaced by the client secret:

```console
$ curl -u demo:<SECRET> -d grant_type=client_credentials -d scope=profile http://127.0.0.1:3000/oauth/token
{"token_type": "Bearer", "access_token": "XUpVEr75OavL4VdLKitjwnvypTJx2fn92JxW1LYiXC", "expires_in": 3600, "scope": "profile"}
```

Call the protected resource with the access token:

```console
$ curl -H "Authorization: Bearer <ACCESS_TOKEN>" http://127.0.0.1:3000/api/resource
{"scope":"profile","client_id":"demo"}
```

The password grant is off by default, as RFC 9700 §2.4 requires:

```console
$ curl -u demo:<SECRET> -d grant_type=password -d username=alice -d password=x http://127.0.0.1:3000/oauth/token
{"error": "unsupported_grant_type"}
```

Enable it in **Server**, then in the client.

## Try dynamic client registration

The default configuration lets any client register itself.
The registration endpoint is `/oauth/register`, and the discovery documents publish it as `registration_endpoint`.
Register a client with a JSON request:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -d '{"client_name":"Demo app","redirect_uris":["http://127.0.0.1:8000/callback"],"token_endpoint_auth_method":"client_secret_basic","scope":"openid profile"}' http://127.0.0.1:3000/oauth/register
{"grant_types": ["authorization_code"], "response_types": ["code"], "redirect_uris": ["http://127.0.0.1:8000/callback"], "token_endpoint_auth_method": "client_secret_basic", "client_name": "Demo app", "scope": "openid profile", "application_type": "web", "id_token_signed_response_alg": "RS256", "require_auth_time": false, "require_signed_request_object": false, "client_id": "WTq5BbF5l2fkN89OqWcLmPhu", "client_secret": "k9wuEF...5qCR", "client_id_issued_at": 1794920968, "client_secret_expires_at": 0, "registration_client_uri": "http://127.0.0.1:3000/oauth/register/WTq5BbF5l2fkN89OqWcLmPhu", "registration_access_token": "6AZu5x...GUc"}
```

The response holds the client secret, shortened here.
It also holds `registration_client_uri` and `registration_access_token`.
Per RFC 7592, the client reads, changes and deletes its registration at that URI, with the registration access token as Bearer token:

```console
$ curl -s -H "Authorization: Bearer <REGISTRATION_ACCESS_TOKEN>" http://127.0.0.1:3000/oauth/register/WTq5BbF5l2fkN89OqWcLmPhu
{"client_id": "WTq5BbF5l2fkN89OqWcLmPhu", "client_secret": "k9wuEF...5qCR", "client_id_issued_at": 1794920968, "client_secret_expires_at": 0, "grant_types": ["authorization_code"], "response_types": ["code"], "redirect_uris": ["http://127.0.0.1:8000/callback"], "token_endpoint_auth_method": "client_secret_basic", "client_name": "Demo app", "scope": "openid profile", "application_type": "web", "id_token_signed_response_alg": "RS256", "require_auth_time": false, "require_signed_request_object": false, "registration_client_uri": "http://127.0.0.1:3000/oauth/register/WTq5BbF5l2fkN89OqWcLmPhu", "registration_access_token": "6AZu5x...GUc"}
```

The server applies the defaults of RFC 7591 §2: the `authorization_code` grant and the `code` response type.
A client that sends only one of `grant_types` and `response_types` gets the other from it:

| The client sends | `grant_types` | `response_types` |
|---|---|---|
| neither | `["authorization_code"]` | `["code"]` |
| `grant_types` only | as sent | `code` with `authorization_code`, `token` with `implicit`, else `[]` |
| `response_types` only | the grants that the response types need | as sent |

So `{"grant_types": ["client_credentials"]}` gets `"response_types": []`.
The values that a client sends never change.

The server refuses a client whose two lists disagree, at registration, at an update, in the client form and at the snapshot import:

- Each response type needs its grants (OIDC Registration §2): `code` needs `authorization_code`, `id_token` and `token` need `implicit`, and the hybrid types need both.
- `authorization_code` and `implicit` each need a response type that uses them (RFC 7591 §2.1).

A client that registers without `scope` gets the scopes of the server, as in the response above: they are the **Scopes** setting of **Server**.
Without scopes in the setting, the client gets none.
An update at the configuration endpoint that sends no `scope` gives the client no scope.
It refuses invalid metadata, such as `private_key_jwt` without `jwks` or `jwks_uri`:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -d '{"redirect_uris":["http://127.0.0.1:8000/callback"],"token_endpoint_auth_method":"private_key_jwt"}' http://127.0.0.1:3000/oauth/register
{"error": "invalid_client_metadata", "error_description": "private_key_jwt needs jwks or jwks_uri."}
```

### Registration modes

Set the mode in **Server**, under **Dynamic registration**:

- `disabled`: the registration endpoint and the client configuration endpoint answer 404, and the discovery documents do not publish `registration_endpoint`.
- `open`: any client can register. This is the default.
- `token`: a client must send the initial access token as Bearer token (RFC 7591 §3).
  The server page shows the token and has a button to replace it.
  The server creates a token when the mode becomes `token`.

The mode and the token are in the configuration document, so a snapshot keeps them.

### Dynamic clients in the web interface

A client that registered itself is a dynamic client.
The client list marks it with `dynamic`.
Its page shows the registration URL and the registration access token, and the form edits it like any other client.
One button of the client list, **Delete the dynamic clients (N)**, deletes all the dynamic clients.
The button shows when at least one dynamic client exists.

## Try OpenID Connect

Clients find the endpoints of the server in its discovery document:

```console
$ curl -s http://127.0.0.1:3000/.well-known/openid-configuration | jq '{issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri}'
{
  "issuer": "http://127.0.0.1:3000",
  "authorization_endpoint": "http://127.0.0.1:3000/oauth/authorize",
  "token_endpoint": "http://127.0.0.1:3000/oauth/token",
  "userinfo_endpoint": "http://127.0.0.1:3000/oauth/userinfo",
  "jwks_uri": "http://127.0.0.1:3000/oauth/jwks"
}
```

Set up the `demo` client of the previous section for the authorization code flow:

1. Open **Clients**, then `demo`.
2. Set **Redirect URIs** to `http://127.0.0.1:8000/callback`.
   No server needs to listen there: the code shows in the address bar of the browser.
3. Check `authorization_code` in **Grant types**, and `code` in **Response types**.
4. Set **Scopes** to `openid profile`.
5. Click **Save**.

The default configuration requires PKCE for all clients.
Create a code verifier, and print an authorization URL with its challenge:

```bash
VERIFIER=$(openssl rand -hex 32)
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=')
echo "http://127.0.0.1:3000/oauth/authorize?response_type=code&client_id=demo&redirect_uri=http://127.0.0.1:8000/callback&scope=openid%20profile&nonce=n-0S6_WzA2Mj&code_challenge=$CHALLENGE&code_challenge_method=S256"
```

Open the URL in a browser, pick a persona, and click **Accept**.
The browser goes to the redirect URI, such as `http://127.0.0.1:8000/callback?code=NfcKoEYKZVGeX3HWX0sfAA6HDZUtwmJl2QpC35gU6saJVXPc`.
In the same shell, exchange the code for the tokens, with `<CODE>` replaced by the code:

```console
$ curl -s -u demo:<SECRET> -d grant_type=authorization_code -d code=<CODE> -d redirect_uri=http://127.0.0.1:8000/callback -d code_verifier=$VERIFIER http://127.0.0.1:3000/oauth/token | tee token.json
{"token_type": "Bearer", "access_token": "BnRYDC5spCh9C4kugcA99yieB5dzFgzDtyTfuBcbk8", "expires_in": 3600, "refresh_token": "Tdh8EtppfPcv7bMcKEQP8FYqz32UrD5Eqos1kCqQQQKnDxzE", "scope": "openid profile", "id_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6ImQ4cnMzM2lqd0IxNHdrWmR6ZWUxbWttZFJNakxtVTJWekN4VlE0RDJzNGsifQ..."}
```

The client may add `response_mode=fragment` or `response_mode=form_post` to the authorization URL.
With `form_post`, the browser gets a page that posts the code to the redirect URI.
The page needs JavaScript.

The ID token is a JWT, shortened in this output.
Read some of its claims:

```console
$ jq '.id_token | split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson | {iss, aud, sub, nonce, auth_time, name}' token.json
{
  "iss": "http://127.0.0.1:3000",
  "aud": [
    "demo"
  ],
  "sub": "c0a1e3d2-7b5f-4e7a-9d2c-1f6b8a4e5c3d",
  "nonce": "n-0S6_WzA2Mj",
  "auth_time": 1794764875,
  "name": "Alice Martin"
}
```

Call the UserInfo endpoint with the access token:

```console
$ curl -s -H "Authorization: Bearer $(jq -r .access_token token.json)" http://127.0.0.1:3000/oauth/userinfo
{"name": "Alice Martin", "given_name": "Alice", "family_name": "Martin", "middle_name": "Claire", "nickname": "Ali", "preferred_username": "alice", "profile": "https://alice.example/profile", "website": "https://alice.example", "gender": "female", "birthdate": "1990-12-10", "zoneinfo": "Europe/Paris", "locale": "fr-FR", "updated_at": 1794764773, "sub": "c0a1e3d2-7b5f-4e7a-9d2c-1f6b8a4e5c3d", "picture": "http://127.0.0.1:3000/personas/1/picture.svg"}
```

### Sign the UserInfo response

The default configuration lets a client ask for a signed UserInfo response.
A client sets `userinfo_signed_response_alg` at registration, or **UserInfo signing algorithm** in the client form:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -d '{"redirect_uris":["http://127.0.0.1:8000/callback"],"scope":"openid profile","userinfo_signed_response_alg":"RS256"}' http://127.0.0.1:3000/oauth/register
{"grant_types": ["authorization_code"], "response_types": ["code"], "redirect_uris": ["http://127.0.0.1:8000/callback"], "token_endpoint_auth_method": "client_secret_basic", "scope": "openid profile", "application_type": "web", "id_token_signed_response_alg": "RS256", "userinfo_signed_response_alg": "RS256", "require_auth_time": false, "require_signed_request_object": false, "client_id": "R0TUuLJ5T6TpN3_j_Dwj5mPj", "client_secret": "_pydD2...OUJ", "client_id_issued_at": 1795614529, "client_secret_expires_at": 0, "registration_client_uri": "http://127.0.0.1:3000/oauth/register/R0TUuLJ5T6TpN3_j_Dwj5mPj", "registration_access_token": "AP7yR3...-Yg"}
```

With an access token of this client, the UserInfo response is a JWT with the content type `application/jwt`.
The payload holds `iss`, `aud` and the claims of the persona:

```console
$ curl -s -H "Authorization: Bearer <ACCESS_TOKEN>" http://127.0.0.1:3000/oauth/userinfo | jq -R 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson | {iss, aud, sub, name}'
{
  "iss": "http://127.0.0.1:3000",
  "aud": "R0TUuLJ5T6TpN3_j_Dwj5mPj",
  "sub": "c0a1e3d2-7b5f-4e7a-9d2c-1f6b8a4e5c3d",
  "name": "Alice Martin"
}
```

The key of the response is the active key of the algorithm.
Its `kid` is in the JWT header, and `/oauth/jwks` publishes the key.
The registration endpoints refuse `userinfo_signed_response_alg` when **UserInfo signing algorithms** holds no algorithm.
A client keeps its algorithm when the list changes, even when the list becomes empty: the server still signs its responses, as it does for ID tokens.

### Use pairwise subjects

A pairwise client gets its own `sub` for each persona (OIDC Core §8.1).
To enable them:

1. In **Server**, check `pairwise` in **Subject types**, then save.
2. In the client form, set **Subject type** to `pairwise`.

The ID token, the UserInfo response and `/api/resource` give the same pairwise `sub`.
The `sub` is the base64url encoding of the SHA-256 hash of the sector, the persona `sub` and a salt of the server.
When **Subject types** holds `pairwise` only, a client without a subject type is a pairwise client.
The sector is the host of **Sector identifier URI**, or the host of the redirect URIs when the field is empty.
Without a sector identifier URI, all the redirect URIs of a pairwise client need the same host.
Clients of one sector get the same `sub` for a persona.
A snapshot import checks a client without subject type as a public client, whatever the subject types of the snapshot.
Without OpenID Connect, every `sub` is public.

The sector identifier URI is a URL that returns a JSON array of strings.
Per OIDC Registration §5, the array lists every redirect URI of the client.
The server fetches the URL when it registers a client, creates one, or saves one whose sector identifier URI or redirect URIs changed. It refuses the client when the fetch fails or the array misses a redirect URI.
The same redirect URIs in another order are not a change.
The URL is `https`, or `http` when `AUTHLIB_INSECURE_TRANSPORT` is set.
A loopback URL such as `http://127.0.0.1` follows the same rule.

The salt is `pairwise_salt` in the configuration document, and a snapshot keeps it.
**Restore the defaults** keeps the salt.
A snapshot import replaces it.
Changing the salt changes every pairwise `sub`.

### Use request objects by reference

A client can send a request object at a URL, in the `request_uri` parameter (RFC 9101 §5.2).
To enable it:

1. In **Server**, switch on **Accept the request_uri parameter**.
2. In the client form, list the URLs in **Request URIs**, one per line.

By default, **Accept registered request URIs only** is on: the server refuses a `request_uri` that is not in the list of the client.
Switch it off to accept a URL that is not in the list.
The URLs are `https`, or `http` when `AUTHLIB_INSECURE_TRANSPORT` is set.
A loopback URL such as `http://127.0.0.1` follows the same rule.
The server verifies and reads the object as it does for the `request` parameter.

The server fetches the URL when it shows the consent page, and again when the persona accepts.
If the document changed in between, the server redirects to the client with `invalid_request_uri`.
An error before the server knows the redirect URI, such as an unregistered `request_uri` or a failed fetch, gives an HTTP 400 response with `invalid_request_uri`.

### Conformance results

The server passes the Config, Basic, Dynamic (with each response type), Implicit, Hybrid, Form Post, RP-Initiated Logout and Back-Channel Logout plans of the OpenID Foundation conformance suite, with a few failures and warnings.
The files of `conformance/expected-failures/` list them, with their reasons.
[`conformance/README.md`](conformance/README.md) explains how to run the suite against the server.

## Try the implicit and hybrid flows

The implicit flow returns the tokens from the authorization endpoint, with no call to the token endpoint.
The hybrid flow returns a code and some tokens from the authorization endpoint, then the client exchanges the code.
Both flows need OpenID Connect: only `code` and `token` work without it.

Enable them in the web interface:

1. In **Server**, check `implicit` in **Grant types**.
   Check the response types to try in **Response types**: `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token`.
   Save.
2. In the `demo` client of the previous section, check `implicit` in **Grant types**, and `id_token token` and `code id_token` in **Response types**.
   The client keeps `authorization_code` and `openid profile`.
   Save.

The form refuses a client whose grant types and response types disagree, as in [Try dynamic client registration](#try-dynamic-client-registration).
Here, `implicit` needs a response type that uses it, such as `id_token token`, and `code id_token` needs both grants.

### Implicit flow

Open this URL in a browser, pick a persona, and click **Accept**:

```text
http://127.0.0.1:3000/oauth/authorize?response_type=id_token%20token&client_id=demo&redirect_uri=http://127.0.0.1:8000/callback&scope=openid%20profile&nonce=n-0S6_WzA2Mj&state=xyz
```

The browser goes to the redirect URI, with the tokens in the fragment.
The ID token is shortened here:

```text
http://127.0.0.1:8000/callback#token_type=Bearer&access_token=WTF4M5ALtSX7FaxK54xPZOt0JxLM7BmtCMyoFPh6hW&expires_in=3600&scope=openid+profile&id_token=eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6ImxtT3NReWxrcWc0ZFc0LVlXdFkzQ1Z0a0pYdGFMT2FvN043QW5wdzRuTE0ifQ...&state=xyz
```

The access token works as in the code flow.
The ID token has an `at_hash` claim.
The ID token of `id_token token` also holds the claims of the scopes, such as `name`.
Per OIDC Core §5.4, these claims belong to the UserInfo response when an access token is issued.
The playground follows the documented `generate_user_info` of Authlib, as in the code flow.

Per OIDC Core §3.2.2.1, the `nonce` parameter is required for `id_token` and `id_token token`.
The server does not check that a nonce is used once.
The client checks that the `nonce` claim of the ID token is the one that it sent (OIDC Core §15.5.2).

### Hybrid flow

The hybrid flow follows the PKCE rules of the code flow.
With the default configuration, the authorization URL needs a code challenge.
Create a code verifier, and print the URL:

```bash
VERIFIER=$(openssl rand -hex 32)
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=')
echo "http://127.0.0.1:3000/oauth/authorize?response_type=code%20id_token&client_id=demo&redirect_uri=http://127.0.0.1:8000/callback&scope=openid%20profile&nonce=n-0S6_WzA2Mj&state=xyz&code_challenge=$CHALLENGE&code_challenge_method=S256"
```

Open the URL in a browser.
The browser goes to the redirect URI, with the code and the ID token in the fragment, such as `http://127.0.0.1:8000/callback#code=tarcahbJgos5t2ZzYdFLqprGBk5pdEJyxHsTT5KkJN2IerSj&expires_in=3600&scope=openid+profile&id_token=eyJ0eXAi...&state=xyz`.
The ID token has a `c_hash` claim.
In the same shell, exchange the code as in the code flow:

```console
$ curl -s -u demo:<SECRET> -d grant_type=authorization_code -d code=<CODE> -d redirect_uri=http://127.0.0.1:8000/callback -d code_verifier=$VERIFIER http://127.0.0.1:3000/oauth/token
{"token_type": "Bearer", "access_token": "PtNl7Hj5dj0Ja3iHZagAVKRNyABop4AhFj3TxVrffs", "expires_in": 3600, "scope": "openid profile", "id_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6ImxtT3NReWxrcWc0ZFc0LVlXdFkzQ1Z0a0pYdGFMT2FvN043QW5wdzRuTE0ifQ..."}
```

The server refuses a nonce that a stored code of the client already holds.
A code is deleted once it is exchanged, so its nonce is then accepted again.
The hybrid types `code id_token`, `code id_token token` and `code token` all need a `nonce` today.
Per OIDC Core §3.3.2.1, the `nonce` is optional for `code token`: this is a gap of Authlib 1.10.0b1.

### Response modes

The default response mode is `query` for `code`, and `fragment` for the other response types.
`response_mode=query` is refused for a response type that returns a token or an ID token.
The error comes in the fragment of the redirect URI:

```text
http://127.0.0.1:8000/callback#error=invalid_request&error_description=The+%27response_mode%27+value+is+not+supported+for+this+response+type.&state=xyz
```

`response_mode=form_post` returns the response in a form that the browser posts to the redirect URI.
Here is the page for `response_type=id_token token`, with the tokens removed:

```html
<html><head><title>Redirecting</title></head><body onload="javascript:document.forms[0].submit()"><form method="post" action="http://127.0.0.1:8000/callback"><input type="hidden" name="token_type" value="Bearer"/><input type="hidden" name="access_token" value="..."/><input type="hidden" name="expires_in" value="3600"/><input type="hidden" name="scope" value="openid"/><input type="hidden" name="id_token" value="..."/><input type="hidden" name="state" value="xyz"/></form></body></html>
```

The page submits the form with JavaScript, so it does not work in a browser without JavaScript.
The redirect URI must accept a POST request.

## Try RP-Initiated Logout

A client sends the browser to the end session endpoint to log the persona out of the server.
This section uses the `demo` client and the tokens of [Try OpenID Connect](#try-openid-connect).

Register the post-logout redirect URI of the client:

1. Open **Clients**, then `demo`.
2. Add `http://127.0.0.1:8000/logged-out` to **Post-logout redirect URIs**.
3. Click **Save**.

Get an ID token with the authorization code flow of [Try OpenID Connect](#try-openid-connect), so that `token.json` holds it.
Print the logout URL:

```bash
URL="http://127.0.0.1:3000/oauth/end-session?id_token_hint=$(jq -r .id_token token.json)&post_logout_redirect_uri=http://127.0.0.1:8000/logged-out&state=xyz"
echo "$URL"
```

Open the URL in the browser that holds the persona.
The server logs the persona out and redirects the browser to `http://127.0.0.1:8000/logged-out?state=xyz`.
To see the redirection without a browser, print the `Location` header:

```console
$ curl -si "$URL" | grep -i ^location
Location: http://127.0.0.1:8000/logged-out?state=xyz
```

curl has no persona in its session, so this logs nothing out.

The server redirects only when the `id_token_hint` is valid and the URI is one of the registered URIs.
With a valid hint and no URI, or an unregistered one, the server logs the persona out and shows the **You are logged out** page.
An invalid hint gets an HTTP 400 response with `invalid_request`.
Per RP-Initiated Logout §3, a server must not redirect without a valid `id_token_hint`, unless it has other means to trust the URI.
This server has none.

Pick a persona again with the authorization URL of [Try OpenID Connect](#try-openid-connect), then open `http://127.0.0.1:3000/oauth/end-session` with no parameters:

1. The server shows the page **A request asks to log you out**, with the persona.
2. Click **Log out** to log the persona out, or **Stay logged in** to keep the session.
3. After **Log out**, the page **You are logged out** shows.

With no persona in the session, the server shows the **You are logged out** page at once.
The server also asks for a confirmation when the `id_token_hint` is valid but belongs to another persona than the one in the session.

The **End session endpoint** switch of the **Server** page turns the endpoint off.

## Try Back-Channel Logout

When a persona session ends, the server posts a logout token to each client that has a back-channel logout URI.
This section runs a local receiver for the `demo` client and the tokens of [Try OpenID Connect](#try-openid-connect).
The server must run with `AUTHLIB_INSECURE_TRANSPORT=1`, as `example.env` sets it, because the receiver uses `http`.

Start a receiver that prints each form it gets.
It listens on `127.0.0.1:8001` and saves the forms to `logout.txt`:

```bash
python3 -c '
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers["Content-Length"])
        print(self.rfile.read(size).decode(), flush=True)
        self.send_response(200)
        self.end_headers()

HTTPServer(("127.0.0.1", 8001), Handler).serve_forever()
' | tee logout.txt
```

The receiver is on `127.0.0.1`, so the server must be allowed to post to private addresses.
In another shell, set up the client:

1. Open **Server**, switch on **Fetch client URLs at private addresses**, and click **Save**.
2. Open **Clients**, then `demo`.
3. Set **Back-channel logout URI** to `http://127.0.0.1:8001/backchannel`.
4. Click **Save**.

The server notifies a client only for the sessions where it issued an ID token after step 4.
Get an ID token with the authorization code flow of [Try OpenID Connect](#try-openid-connect).
Use a new `nonce` in the authorization URL: the server refuses a `nonce` it has already seen, with `invalid_request` and `Replay attack`.
The ID token holds the session ID in `sid`:

```console
$ jq '.id_token | split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson | {iss, aud, sub, sid}' token.json
{
  "iss": "http://127.0.0.1:3000",
  "aud": [
    "demo"
  ],
  "sub": "c0a1e3d2-7b5f-4e7a-9d2c-1f6b8a4e5c3d",
  "sid": "lH2MggN_vI5Y38tOoS4Tyg"
}
```

Click **Forget persona** in the menu of the web interface.
The session ends, and the server shows one message for each notified client:

```text
Back-channel logout sent to demo: HTTP 200.
```

A client that fails gets an error message with the reason.
Without the **Fetch client URLs at private addresses** setting, the message is `Back-channel logout to demo failed: address 127.0.0.1 is not public.`

The receiver prints the logout token, shortened here:

```console
logout_token=eyJ0eXAiOiJsb2dvdXQrand0IiwiYWxnIjoiUlMyNTYiLCJraWQiOiJXYlk0THph...
```

Decode it with the same `jq` filter, on `logout.txt`:

```console
$ jq -R 'ltrimstr("logout_token=") | split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson | {iss, aud, sub, sid, events}' logout.txt
{
  "iss": "http://127.0.0.1:3000",
  "aud": "demo",
  "sub": "c0a1e3d2-7b5f-4e7a-9d2c-1f6b8a4e5c3d",
  "sid": "lH2MggN_vI5Y38tOoS4Tyg",
  "events": {
    "http://schemas.openid.net/event/backchannel-logout": {}
  }
}
```

The `sid` of the logout token is the `sid` of the ID token.

The end session endpoint of [Try RP-Initiated Logout](#try-rp-initiated-logout) and the choice of another persona also end the session and send the logout tokens.
For the end session endpoint, the **You are logged out** page lists the results.

The **Back-channel logout** switch of the **Server** page turns the feature off.

## Configuration

The server reads its configuration from environment variables.
`example.env` lists them.
Copy it to `.env`: the `auth-server-playground` command loads `.env` from the current directory.

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | generated | Key that signs the session cookies. Without it, the server generates a key once and stores it in the database. |
| `DATABASE_URL` | `sqlite:///db.sqlite` | SQLAlchemy database URL. A relative SQLite path goes in the Flask instance folder. |
| `INITIAL_SNAPSHOT` | unset | Snapshot file loaded when the database is empty. An invalid file stops the server. |
| `PROXY_FIX` | `false` | Set to `true` behind a reverse proxy. |
| `AUTHLIB_INSECURE_TRANSPORT` | unset | Set to `1` to accept plain HTTP requests, and `http` URLs for `request_uris` and `sector_identifier_uri`. |
| `FLASK_RUN_HOST` | `127.0.0.1` | Address of the `auth-server-playground` command. |
| `FLASK_RUN_PORT` | `3000` | Port of the `auth-server-playground` command. |
| `FLASK_DEBUG` | `False` | Set to `True` to enable the Flask debug mode. |

Per RFC 6749 §3.1 and §3.2, the OAuth 2.0 endpoints require TLS.
The server accepts plain HTTP on loopback addresses, such as `127.0.0.1`.
On other hosts, plain HTTP requests get an `insecure_transport` error, unless `AUTHLIB_INSECURE_TRANSPORT` is set.
Never set it in production.

The Docker image serves the server with [Granian](https://github.com/emmett-framework/granian), configured by these variables:

| Variable | Value in the image | Description |
|---|---|---|
| `GRANIAN_HOST` | `0.0.0.0` | Address the server listens on. |
| `GRANIAN_PORT` | `3000` | Port the server listens on. |
| `GRANIAN_INTERFACE` | `wsgi` | Interface between Granian and the application. |
| `GRANIAN_LOG_ACCESS_ENABLED` | `true` | Log each request. |
| `GRANIAN_WORKERS` | `1` | Number of worker processes. |

Granian reads its other settings from `GRANIAN_*` variables too.
The workers share the key stored in the database, so several workers need no `SECRET_KEY`.

### Client keys and JWT authentication

A client has keys when its metadata holds `jwks` (a JWK Set with public keys) or `jwks_uri` (the URL of a JWK Set).
The two exclude each other.
The `jwks_uri` is `https`, or `http` when `AUTHLIB_INSECURE_TRANSPORT` is set.
A loopback URL such as `http://127.0.0.1` follows the same rule.
The server reads the keys to verify the JWTs of the client.
With several keys, the JWT header needs a `kid`. With one key, it can omit it.

The `private_key_jwt` method needs keys.
The client signs an assertion with a private key (RFC 7523 §2.2).
The server accepts RS256, PS256, ES256 and Ed25519.

The `client_secret_jwt` method uses the client secret.
The client signs the assertion with HS256.

For both methods, the client sends `client_assertion_type` and `client_assertion` to the token endpoint, and to the revocation endpoint when it is on.
The `aud` claim is the issuer or the URL of the token endpoint.
Each `jti` is accepted once.
The client can set `token_endpoint_auth_signing_alg` to allow one algorithm only.
In **Server**, uncheck an algorithm of the token endpoint to refuse it.

The server checks the method registered by the client on every endpoint.
A `client_secret_post` client that sends Basic credentials to `/oauth/revoke` is refused.

The server checks a signed request object with the same client keys.
With HS256, the key is the client secret, and a public client gets `invalid_request_object`.
An algorithm that the server does not support gives `invalid_request`.

### Private addresses

The server fetches `jwks_uri` when it verifies a JWT, `sector_identifier_uri` when a client is saved or registered, and the `request_uri` of an authorization request.
It also posts the logout tokens to the `backchannel_logout_uri` of a client.
The fetch accepts `https` only, or `http` when `AUTHLIB_INSECURE_TRANSPORT` is set.
The server checks the URL again at each fetch: a URL stored with the variable fails once it is removed.
The fetch follows no redirect, waits 5 seconds for each operation and 10 seconds in total, and reads 64 KiB at most.
The post of a logout token also follows no redirect, and waits 5 seconds for each operation and 10 seconds in total.
It reads only the HTTP status of the answer.
The 10 seconds do not include the DNS resolution of the host name.
The **Fetch client URLs at private addresses** setting of **Server** controls the addresses.
It is off by default: the server refuses URLs that resolve to private, loopback or link-local addresses.
Switch it on to let a client on `localhost` work.
The setting is `outbound_private_addresses` in the configuration document.

## Run in production

The web interface has no authentication.
Anyone who reaches it can read the client secrets, export a snapshot, and replace the configuration, the personas and the clients.
Only expose the server to people who may change it.

The `auth-server-playground` command uses the Flask development server.
It is enough for local tests.
For a public deployment, install the `granian` extra and serve the application with Granian:

```bash
uv sync --extra granian
uv run granian --interface wsgi --factory --host 0.0.0.0 --port 3000 --env-files .env auth_server_playground:create_app
```

`--workers` sets the number of worker processes.

## Run behind a reverse proxy

Behind a reverse proxy or a load balancer, enable the proxy support:

```bash
export PROXY_FIX=true
```

The server then trusts the `X-Forwarded-Proto` and `X-Forwarded-Prefix` headers set by the closest proxy.
When the proxy handles TLS, the server sees HTTPS requests and accepts them.
Under a sub-path, the redirections start with the path prefix.
The server also trusts `X-Forwarded-For`, which only changes the client address in the logs.
Only enable it when a proxy is present.
Without a proxy, clients could forge these headers.

The proxy must set `X-Forwarded-Proto` and forward the original `Host` header.
It must also set `X-Forwarded-Prefix`, or clear it when the server is at the root of the domain.
Otherwise clients could send their own prefix.
With nginx, at the root of the domain:

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix "";
}
```

Under a sub-path, the proxy removes the prefix from the request path and sends it in `X-Forwarded-Prefix`:

```nginx
location /auth/ {
    proxy_pass http://127.0.0.1:3000/;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /auth;
}
```

## Development

Run the tests:

```bash
uv run pytest
```

Install the Git hooks that check the code style and the commit messages:

```bash
uv run prek install
```

After a change to a translatable string, update the catalog, then translate the new strings in `src/auth_server_playground/translations/fr/LC_MESSAGES/messages.po`:

```bash
uv run prek run pybabel-extract --all-files
uv run pybabel update -i src/auth_server_playground/translations/messages.pot -d src/auth_server_playground/translations
```

The front-end dependencies are listed in `package.json` and copied in `src/auth_server_playground/static/vendor`.
To update one, install the new version and copy its files:

```bash
npm install <PACKAGE>@<VERSION>
npm run vendor
```

## License

The server is distributed under the BSD 3-Clause license. See [LICENSE](LICENSE).
It started from the [example OAuth 2.0 server](https://github.com/authlib/example-oauth2-server) of Authlib.
