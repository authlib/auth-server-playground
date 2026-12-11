# Try OpenID Connect

This guide runs the authorization code flow with OpenID Connect, then shows signed UserInfo responses, pairwise subjects and request objects by reference.
It assumes the `demo` client of [Try the client credentials grant](../README.md#try-the-client-credentials-grant), and `curl`, `jq` and `openssl`.
The implicit and hybrid flows are in [Try the implicit and hybrid flows](implicit-hybrid.md).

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

Set up the `demo` client for the authorization code flow:

1. Open **Clients**, then `demo`.
2. Set **Redirect URIs** to `http://127.0.0.1:8000/callback`.
   No server needs to listen there: the code shows in the address bar of the browser.
3. Check `authorization_code` in **Grant types**, and `code` in **Response types**.
4. In **Scopes**, type `openid`, then pick it in the list. Do the same for `profile`.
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
$ jq '.id_token | split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson | {iss, aud, sub, nonce, auth_time}' token.json
{
  "iss": "http://127.0.0.1:3000",
  "aud": "demo",
  "sub": "c0a1e3d2-7b5f-4e7a-9d2c-1f6b8a4e5c3d",
  "nonce": "n-0S6_WzA2Mj",
  "auth_time": 1794764875
}
```

The ID token holds no claims of the `profile` scope.
Per OIDC Core §5.4, these claims are in the UserInfo response when an access token is issued.
The `id_token` member of the `claims` parameter (OIDC Core §5.5) adds a claim to the ID token.

Call the UserInfo endpoint with the access token:

```console
$ curl -s -H "Authorization: Bearer $(jq -r .access_token token.json)" http://127.0.0.1:3000/oauth/userinfo
{"name": "Alice Martin", "given_name": "Alice", "family_name": "Martin", "middle_name": "Claire", "nickname": "Ali", "preferred_username": "alice", "profile": "https://alice.example/profile", "website": "https://alice.example", "gender": "female", "birthdate": "1990-12-10", "zoneinfo": "Europe/Paris", "locale": "fr-FR", "updated_at": 1794764773, "sub": "c0a1e3d2-7b5f-4e7a-9d2c-1f6b8a4e5c3d", "picture": "http://127.0.0.1:3000/personas/1/picture.svg"}
```

## Sign the UserInfo response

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

## Use pairwise subjects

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

## Use request objects by reference

A client can send a request object at a URL, in the `request_uri` parameter (RFC 9101 §5.2).
To enable it:

1. In **Server**, switch on **Accept the request_uri parameter**.
2. In the client form, add each URL to **Request URIs**.

By default, **Accept registered request URIs only** is on: the server refuses a `request_uri` that is not in the list of the client.
Switch it off to accept a URL that is not in the list.
The URLs are `https`, or `http` when `AUTHLIB_INSECURE_TRANSPORT` is set.
A loopback URL such as `http://127.0.0.1` follows the same rule.
The server verifies and reads the object as it does for the `request` parameter.

The server fetches the URL when it shows the consent page, and again when the persona accepts.
If the document changed in between, the server redirects to the client with `invalid_request_uri`.
A `request_uri` that the server refuses or cannot fetch, such as an unregistered one, sends the browser to the redirect URI with `invalid_request_uri` and the `state` of the request.

## Conformance results

The server passes the Config, Basic, Dynamic (with each response type), Implicit, Hybrid, Form Post, RP-Initiated Logout and Back-Channel Logout plans of the OpenID Foundation conformance suite, with a few failures and warnings.
The files of `conformance/expected-failures/` list them, with their reasons.
[`conformance/README.md`](../conformance/README.md) explains how to run the suite against the server.
