# Run in production

This guide serves the server with Granian, behind a reverse proxy.
The environment variables are in [Configuration](configuration.md).

The web interface has no authentication.
Anyone who reaches it can read the client secrets, export a snapshot, and replace the configuration, the personas and the clients.
Only expose the server to people who may change it.
All the pages of the web interface are under `/admin/`, and no other path starts with `/admin`.
The management API is under `/admin/api/`, with no authentication either.
It can rotate the signing keys.
The proxy can restrict this prefix, for example to a list of addresses, and leave the OAuth 2.0 endpoints, the persona and consent pages and the home page public.
The rule must match the decoded path, as an nginx `location` does: the server decodes `%61dmin` to `admin`.
Behind a path prefix, the web interface is under `<prefix>/admin/`.

The `auth-server-playground run` command uses the Flask development server.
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

## Report the errors to Sentry

The server can report its errors to [Sentry](https://sentry.io).
Install the `sentry` extra, then set the DSN of the Sentry project:

```bash
uv sync --extra granian --extra sentry
export SENTRY_DSN="https://<key>@<host>/<project>"
```

The Docker image has the extra.
The server does not start when `SENTRY_DSN` is set without the extra.

The reports hold the stack trace, the URL without its query string, and the SQL queries without their values.
The server does not collect request bodies, query strings, cookies, user data or the variables of the stack frames.
The reports hold the values of a few request headers, such as `User-Agent`.
They also hold the message of the exception, which can quote a value of the request.
