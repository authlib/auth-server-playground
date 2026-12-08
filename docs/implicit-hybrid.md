# Try the implicit and hybrid flows

This guide runs the implicit and hybrid flows, and the response modes.
It assumes the `demo` client and the shell of [Try OpenID Connect](openid-connect.md).

The implicit flow returns the tokens from the authorization endpoint, with no call to the token endpoint.
The hybrid flow returns a code and some tokens from the authorization endpoint, then the client exchanges the code.
Both flows need OpenID Connect: only `code` and `token` work without it.

Enable them in the web interface:

1. In **Server**, check `implicit` in **Grant types**.
   Check the response types to try in **Response types**: `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token`.
   Save.
2. In the `demo` client of [Try OpenID Connect](openid-connect.md), check `implicit` in **Grant types**, and `id_token token` and `code id_token` in **Response types**.
   The client keeps `authorization_code` and `openid profile`.
   Save.

The form refuses a client whose grant types and response types disagree, as in [Try dynamic client registration](dynamic-registration.md).
Here, `implicit` needs a response type that uses it, such as `id_token token`, and `code id_token` needs both grants.

## Implicit flow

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

## Hybrid flow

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

## Response modes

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
