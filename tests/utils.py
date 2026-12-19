import base64
from urllib.parse import parse_qs
from urllib.parse import urlencode
from urllib.parse import urlparse

from authlib.common.security import generate_token
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from joserfc import jwt
from joserfc.jwk import KeySet

CODE_VERIFIER = generate_token(48)
REDIRECT_URI = "http://client.test/callback"


def session_of(app, testapp):
    """Return the Flask session of the test application."""
    serializer = app.session_interface.get_signing_serializer(app)
    return serializer.loads(testapp.cookies[app.config["SESSION_COOKIE_NAME"]])


def basic_auth(client):
    credentials = f"{client['client_id']}:{client['client_secret']}"
    encoded = base64.b64encode(credentials.encode()).decode()
    return {"Authorization": f"Basic {encoded}"}


def bearer(access_token):
    return {"Authorization": f"Bearer {access_token}"}


def error_page_code(res):
    """Return the error code that the HTML error page shows."""
    return res.html.select_one("#error-code").text


def authorize_url(**params):
    """Build an authorization URL. Parameters set to None are left out."""
    query = {key: value for key, value in params.items() if value is not None}
    return "/oauth/authorize?" + urlencode(query)


def csrf_token(testapp):
    """Return a valid CSRF token. It works for every form of the session."""
    return testapp.get("/admin/en/server").forms["server"]["csrf_token"].value


def forget(testapp, **kwargs):
    """Click « Forget persona » in the menu of the admin pages."""
    return testapp.get("/admin/en/").forms["forget"].submit(**kwargs)


def select_persona(testapp, persona):
    """Choose the persona in the persona selector."""
    form = testapp.get("/interaction/persona").forms["select-persona"]
    form["persona"] = str(persona["id"])
    return form.submit()


def log_in_on_the_way(res, persona):
    """Choose the persona after a redirection to the persona selector.

    Return the response of the request that the selector sends back to.
    """
    form = res.follow().forms["select-persona"]
    form["persona"] = str(persona["id"])
    return form.submit().follow()


def consent(testapp, url, *, accept=True):
    """Open the consent page and accept or deny."""
    form = testapp.get(url).forms["consent"]
    return form.submit("accept" if accept else "deny")


def callback_params(res, *, fragment=False):
    """Return the parameters of a redirection to the client."""
    assert res.location.startswith(REDIRECT_URI)
    url = urlparse(res.location)
    query = url.fragment if fragment else url.query
    return {key: values[0] for key, values in parse_qs(query).items()}


def password_token(testapp, client, persona, *, status=200, **params):
    """Request a token with the password grant. Any password is accepted."""
    return testapp.post(
        "/oauth/token",
        {
            "grant_type": "password",
            "username": persona["preferred_username"],
            "password": "anything",
            "scope": "profile",
            **params,
        },
        headers=basic_auth(client),
        status=status,
    )


def client_credentials_token(testapp, client, *, status=200, **params):
    """Request a token with the client credentials grant."""
    return testapp.post(
        "/oauth/token",
        {"grant_type": "client_credentials", **params},
        headers=basic_auth(client),
        status=status,
    )


def oidc_url(client, **params):
    """Build an OpenID Connect authorization URL. None leaves a parameter out."""
    return authorize_url(
        **{
            "response_type": "code",
            "client_id": client["client_id"],
            "redirect_uri": REDIRECT_URI,
            "scope": "openid profile",
            "state": "xyz",
            "nonce": generate_token(16),
            "code_challenge": create_s256_code_challenge(CODE_VERIFIER),
            "code_challenge_method": "S256",
            **params,
        }
    )


def implicit_url(client, **params):
    """Build an implicit flow authorization URL. None leaves a parameter out."""
    return authorize_url(
        **{
            "response_type": "id_token token",
            "client_id": client["client_id"],
            "redirect_uri": REDIRECT_URI,
            "scope": "openid profile",
            "state": "xyz",
            "nonce": generate_token(16),
            **params,
        }
    )


def exchange_code(testapp, client, code, *, status=200):
    return testapp.post(
        "/oauth/token",
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": CODE_VERIFIER,
        },
        headers=basic_auth(client),
        status=status,
    )


def decode_id_token(testapp, id_token):
    """Verify the ID token with the published JWKS. Return the joserfc token."""
    key_set = KeySet.import_key_set(testapp.get("/oauth/jwks").json)
    return jwt.decode(
        id_token, key_set, algorithms=["RS256", "PS256", "ES256", "Ed25519"]
    )


def section_of(res, field_id):
    """Return the heading of the form section that holds the field."""
    section = res.html.select_one(f"#wrap-{field_id}").find_parent("section")
    return section.find("h3").get_text(" ", strip=True)


def form_params(form, rows=None, picks=None, submitter=None):
    """Return the fields of the WebTest form with the values of its lists and comboboxes.

    ``rows`` maps a FieldList name to its values. ``picks`` maps a
    combobox name to its values. The posted fields of these names are
    replaced.
    """
    rows = rows or {}
    picks = picks or {}
    names = {*rows, *picks}
    params = [
        (key, value)
        for key, value in form.submit_fields(submitter)
        if not any(key == name or key.startswith(f"{name}-") for name in names)
    ]
    for name, values in rows.items():
        params.extend((f"{name}-{index}", value) for index, value in enumerate(values))

    for name, values in picks.items():
        params.extend((f"{name}-value", value) for value in values)

    return params


def htmx_post(form, source_id, picks=None, **kwargs):
    """Post the WebTest form as htmx does when the element with this id fires."""
    return form.response.goto(
        form.action,
        method="post",
        params=form_params(form, picks=picks),
        headers={"HX-Request": "true", "HX-Source": f"#{source_id}"},
        **kwargs,
    )


def submit_with(form, rows=None, picks=None, submitter="save", **kwargs):
    """Submit the WebTest form with the values of its lists and comboboxes."""
    params = form_params(form, rows, picks, submitter)
    return form.response.goto(form.action, method=form.method, params=params, **kwargs)
