# Auth Server Playground

An OAuth 2.0 and OpenID Connect authorization server built with [Authlib](https://authlib.org/), configured from a web interface.
Run it to test and debug an OAuth 2.0 or OpenID Connect client, or to try the server features of Authlib.
For a client to test an authorization server, see [Auth Client Playground](https://github.com/authlib/auth-client-playground).

This page shows how to run the server and get a first token.
It assumes basic knowledge of OAuth 2.0 and OpenID Connect.
It does not explain how to build a server with Authlib: for that, read the [Authlib documentation](https://docs.authlib.org/) and the [example OAuth 2.0 server](https://github.com/authlib/example-oauth2-server).

## Features

- A web interface to configure the server, its signing keys, its clients and its personas, the users that the server logs in without a password.
- Snapshots: export and import the whole configuration as a JSON file.
- The authorization code (with PKCE), implicit, password, client credentials and refresh token grants, and token revocation.
- Dynamic client registration and client configuration (RFC 7591, RFC 7592).
- OpenID Connect: ID tokens, UserInfo, discovery, request objects, pairwise subjects, the hybrid flow, RP-Initiated Logout and Back-Channel Logout.

[Features](https://github.com/authlib/auth-server-playground/blob/main/docs/features.md) lists them in detail.

## Run the server

Run the server from the source code with [uv](https://docs.astral.sh/uv/):

```console
$ uv run auth-server-playground run
 * Serving Flask app 'auth_server_playground'
 * Debug mode: off
WARNING: This is a development server. Do not use it in a production deployment. Use a production WSGI server instead.
 * Running on http://127.0.0.1:3000
Press CTRL+C to quit
```

Open `http://127.0.0.1:3000/` to see the issuer and the discovery URLs.
The web interface is at `http://127.0.0.1:3000/admin/`.
The [command line](https://github.com/authlib/auth-server-playground/blob/main/docs/command-line.md) does the same.
The server stores its data in a SQLite database in the Flask instance folder.
At start, the server creates the missing tables, but it does not change the existing ones.
After an update that changes a table, remove the database: the server creates a new one.
Remove `db.sqlite` with its `db.sqlite-wal` and `db.sqlite-shm` files.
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
4. In **Scopes**, type `profile`, then pick it in the list.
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

## Documentation

- [Features](https://github.com/authlib/auth-server-playground/blob/main/docs/features.md): what the server supports.
- [Try dynamic client registration](https://github.com/authlib/auth-server-playground/blob/main/docs/dynamic-registration.md)
- [Try OpenID Connect](https://github.com/authlib/auth-server-playground/blob/main/docs/openid-connect.md)
- [Try the implicit and hybrid flows](https://github.com/authlib/auth-server-playground/blob/main/docs/implicit-hybrid.md)
- [Try the OpenID Connect logouts](https://github.com/authlib/auth-server-playground/blob/main/docs/logout.md)
- [Manage the server from the command line](https://github.com/authlib/auth-server-playground/blob/main/docs/command-line.md)
- [Configuration](https://github.com/authlib/auth-server-playground/blob/main/docs/configuration.md): the environment variables, the client keys and the fetched URLs.
- [Run in production](https://github.com/authlib/auth-server-playground/blob/main/docs/production.md): Granian and reverse proxies.
- [Development](https://github.com/authlib/auth-server-playground/blob/main/docs/development.md): tests, Git hooks, translations and front-end dependencies.

## License

The server is distributed under the BSD 3-Clause license. See [LICENSE](https://github.com/authlib/auth-server-playground/blob/main/LICENSE).
It started from the [example OAuth 2.0 server](https://github.com/authlib/example-oauth2-server) of Authlib.
