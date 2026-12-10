# Try the OpenID Connect logouts

This guide logs a persona out with RP-Initiated Logout, then with Back-Channel Logout.
It assumes the `demo` client and the tokens of [Try OpenID Connect](openid-connect.md).

## Try RP-Initiated Logout

A client sends the browser to the end session endpoint to log the persona out of the server.
This section uses the `demo` client and the tokens of [Try OpenID Connect](openid-connect.md).

Register the post-logout redirect URI of the client:

1. Open **Clients**, then `demo`.
2. Add `http://127.0.0.1:8000/logged-out` to **Post-logout redirect URIs**.
3. Click **Save**.

Get an ID token with the authorization code flow of [Try OpenID Connect](openid-connect.md), so that `token.json` holds it.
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

The server redirects only to one of the registered URIs.
With a valid hint and no URI, or an unregistered one, the server logs the persona out and shows the **You are logged out** page.
An invalid hint gets an error page with `invalid_request` and HTTP 400.

Without `id_token_hint`, the server asks the user to confirm the logout.
Per RP-Initiated Logout §3, a server must not redirect without a valid `id_token_hint`, unless it has other means to trust the URI.
Here, the confirmation is that means.
Pick a persona again with the authorization URL of [Try OpenID Connect](openid-connect.md), then open this URL:

```text
http://127.0.0.1:3000/oauth/end-session?client_id=demo&post_logout_redirect_uri=http://127.0.0.1:8000/logged-out&state=xyz
```

1. The server shows the page **demo asks to log you out**, with the persona.
2. Click **Log out** to log the persona out, or **Stay logged in** to keep the session.
3. After **Log out**, the server redirects the browser to `http://127.0.0.1:8000/logged-out?state=xyz`.

**Stay logged in** goes to the server home page, not to the client.
Without `client_id`, or with an unregistered URI, the page **You are logged out** shows after **Log out**.
With no persona in the session, nobody confirms: the server shows the **You are logged out** page at once, and does not redirect.
The server also asks for a confirmation when the `id_token_hint` is valid but belongs to another persona than the one in the session.

The **End session endpoint** switch of the **Server** page turns the endpoint off.

## Try Back-Channel Logout

When a persona session ends, the server posts a logout token to each client that has a back-channel logout URI.
This section runs a local receiver for the `demo` client and the tokens of [Try OpenID Connect](openid-connect.md).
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
Get an ID token with the authorization code flow of [Try OpenID Connect](openid-connect.md).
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
