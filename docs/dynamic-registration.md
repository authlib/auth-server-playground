# Try dynamic client registration

This guide registers a client through RFC 7591 and RFC 7592, then shows the registration settings.
It assumes a running server, as in the [README](../README.md#run-the-server).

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

A client registered without a secret cannot switch to a method that needs one: the server answers `invalid_client_metadata`, and the client must register again.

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

A client that registers without `scope` gets the scopes of the server, as in the first registration response: they are the **Scopes** setting of **Server**.
Without scopes in the setting, the client gets none.
An update at the configuration endpoint that sends no `scope` gives the client no scope.
It refuses invalid metadata, such as `private_key_jwt` without `jwks` or `jwks_uri`:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -d '{"redirect_uris":["http://127.0.0.1:8000/callback"],"token_endpoint_auth_method":"private_key_jwt"}' http://127.0.0.1:3000/oauth/register
{"error": "invalid_client_metadata", "error_description": "private_key_jwt needs jwks or jwks_uri."}
```

## Registration modes

Set the mode in **Server**, under **Dynamic registration**:

- `disabled`: the registration endpoint and the client configuration endpoint answer 404, and the discovery documents do not publish `registration_endpoint`.
- `open`: any client can register. This is the default.
- `token`: a client must send the initial access token as Bearer token (RFC 7591 §3).
  The server page shows the token and has a button to replace it.
  The server creates a token when the mode becomes `token`.

The mode and the token are in the configuration document, so a snapshot keeps them.

## Dynamic clients in the web interface

A client that registered itself is a dynamic client.
The client list marks it with `dynamic`.
Its page shows the registration URL and the registration access token, and the form edits it like any other client.
One button of the client list, **Delete the dynamic clients (N)**, deletes all the dynamic clients.
The button shows when at least one dynamic client exists.
