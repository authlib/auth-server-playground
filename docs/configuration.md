# Configuration

This page lists the environment variables, the client keys and the rules for the URLs that the server fetches.
The settings of the web interface are on its **Server** page.
Deployment is in [Run in production](production.md).

The server reads its configuration from environment variables.
`example.env` lists them.
Copy it to `.env`: the `auth-server-playground` command loads `.env` from the current directory.

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | generated | Key that signs the session cookies. Without it, the server generates a key once and stores it in the database. |
| `DATABASE_URL` | `sqlite:///db.sqlite` | SQLAlchemy database URL. A relative SQLite path goes in the Flask instance folder. |
| `INITIAL_SNAPSHOT` | unset | Snapshot file loaded when the database is empty. An invalid file stops the server. |
| `PROXY_FIX` | `false` | Set to `true` behind a reverse proxy. |
| `OUTBOUND_ALLOWED_HOSTS` | unset | Host names or `host:port` pairs, separated by commas, that the server reaches even at a private address. See [Private addresses](#private-addresses). |
| `AUTHLIB_INSECURE_TRANSPORT` | unset | Set to `1` to accept plain HTTP requests, and `http` URLs for `request_uris` and `sector_identifier_uri`. |
| `SENTRY_DSN` | unset | DSN of the Sentry project that receives the errors. See [Report the errors to Sentry](production.md#report-the-errors-to-sentry). |
| `SENTRY_ENVIRONMENT` | `production` | Environment of the Sentry reports. |
| `SENTRY_RELEASE` | `auth-server-playground@<version>` | Release of the Sentry reports. |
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

## Client keys and JWT authentication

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
The client can set `token_endpoint_auth_signing_alg` to allow one algorithm only at the token endpoint (OIDC Registration §2).
In **Server**, uncheck an algorithm of the token endpoint to refuse it.

The server checks the method registered by the client on every endpoint.
A `client_secret_post` client that sends Basic credentials to `/oauth/revoke` is refused.

The server checks a signed request object with the same client keys.
With HS256, the key is the client secret, and a public client gets `invalid_request_object`.
An algorithm that the server does not support gives `invalid_request_object`.

## Private addresses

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

`OUTBOUND_ALLOWED_HOSTS` lets the server reach some host names at a private address while the setting is off.
It fits a deployment where a client runs on the same host, behind a private or link-local address.
Each entry is a host name, or a host name and a port:

```bash
OUTBOUND_ALLOWED_HOSTS=client.example.com:443
```

An entry without port allows every port of the host.
Any registered client can make the server send requests to these ports, so prefer an entry with a port.
The match is exact and ignores case.
Wildcards and IP addresses are not supported.
An internationalized host name must be in its ASCII form, such as `xn--bcher-kva.example`.
The other host names are still checked.
A wrong entry stops the server at start.
