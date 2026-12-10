import base64
import time

import pytest
from joserfc import jwt
from joserfc.jwk import ECKey

from auth_server_playground import keys
from auth_server_playground.server import get_server
from tests.conftest import make_client
from tests.utils import callback_params
from tests.utils import consent
from tests.utils import error_page_code
from tests.utils import exchange_code
from tests.utils import forget
from tests.utils import oidc_url
from tests.utils import select_persona

LOGOUT_URI = "http://client.test/logged-out"


@pytest.fixture
def logout_client(app):
    """Confidential OpenID Connect client with a post-logout redirect URI."""
    return make_client(
        app,
        client_id="logout-client",
        client_secret="logout-secret",
        metadata={
            "scope": "openid profile",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_basic",
            "post_logout_redirect_uris": [LOGOUT_URI],
        },
    )


def id_token(testapp, client):
    """Run the code flow with consent, and return the raw ID token."""
    code = callback_params(consent(testapp, oidc_url(client)))["code"]
    return exchange_code(testapp, client, code).json["id_token"]


def prompt_none(testapp, client):
    """Return the callback params of a prompt=none request."""
    return callback_params(testapp.get(oidc_url(client, prompt="none")))


def is_logged_in(testapp, client):
    """Tell whether prompt=none still gives a code."""
    return "code" in prompt_none(testapp, client)


def assert_logged_out(testapp, client):
    """Check that prompt=none answers login_required."""
    assert prompt_none(testapp, client)["error"] == "login_required"


def signed_hint(app, claims):
    """Sign claims with the active RS256 key of the server."""
    with app.app_context():
        header = {"alg": "RS256", "kid": keys.active_kid("RS256")}
        return jwt.encode(header, claims, keys.private_key_set())


def unsigned(token):
    """Return the token with alg none and no signature."""
    _, payload, _ = token.split(".")
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    return f"{header}.{payload}."


def test_endpoint_is_published(testapp):
    metadata = testapp.get("/.well-known/openid-configuration").json
    assert metadata["end_session_endpoint"] == "http://localhost/oauth/end-session"


def test_disabled_endpoint(app, testapp, configure):
    configure(settings={"end_session_enabled": False})
    testapp.get("/oauth/end-session", status=404)
    with app.test_request_context("/oauth/end-session"):
        with pytest.raises(RuntimeError):
            get_server().validate_endpoint_request("end_session")


def test_endpoint_without_openid(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    testapp.get("/oauth/end-session", status=404)


def test_logout_redirects_with_state(logged_in, logout_client):
    hint = id_token(logged_in, logout_client)
    res = logged_in.get(
        "/oauth/end-session",
        {
            "id_token_hint": hint,
            "post_logout_redirect_uri": LOGOUT_URI,
            "state": "abc",
        },
        status=303,
    )
    assert res.location == f"{LOGOUT_URI}?state=abc"
    assert_logged_out(logged_in, logout_client)


@pytest.mark.parametrize(
    "uri", [None, "http://client.test/other", f"{LOGOUT_URI}?foo=bar"]
)
def test_logout_without_registered_uri(logged_in, logout_client, uri):
    params = {"id_token_hint": id_token(logged_in, logout_client)}
    if uri:
        params["post_logout_redirect_uri"] = uri

    res = logged_in.get("/oauth/end-session", params, status=200)
    assert res.html.select_one("#logged-out")
    assert_logged_out(logged_in, logout_client)


def test_expired_hint_is_accepted(app, logged_in, logout_client, persona):
    now = int(time.time())
    hint = signed_hint(
        app,
        {
            "iss": "http://localhost",
            "aud": "logout-client",
            "sub": persona["sub"],
            "iat": now - 7200,
            "exp": now - 3600,
        },
    )
    params = {"id_token_hint": hint, "post_logout_redirect_uri": LOGOUT_URI}
    logged_in.get("/oauth/end-session", params, status=303)


def test_hint_with_two_audiences(app, logged_in, logout_client, persona):
    id_token(logged_in, logout_client)
    claims = {
        "iss": "http://localhost",
        "aud": ["logout-client", "other-client"],
        "sub": persona["sub"],
    }
    params = {
        "id_token_hint": signed_hint(app, claims),
        "post_logout_redirect_uri": LOGOUT_URI,
    }
    res = logged_in.get("/oauth/end-session", params, status=200)
    assert res.html.select_one("#logged-out")
    assert_logged_out(logged_in, logout_client)


def test_hint_of_another_persona_asks_for_confirmation(
    app, logged_in, logout_client, other_persona
):
    id_token(logged_in, logout_client)
    claims = {
        "iss": "http://localhost",
        "aud": "logout-client",
        "sub": other_persona["sub"],
    }
    params = {
        "id_token_hint": signed_hint(app, claims),
        "post_logout_redirect_uri": LOGOUT_URI,
        "state": "s",
    }
    res = logged_in.get("/oauth/end-session", params, status=200)
    assert res.forms["end-session"]
    assert is_logged_in(logged_in, logout_client)

    res = res.forms["end-session"].submit("confirm", status=303)
    assert res.location == f"{LOGOUT_URI}?state=s"
    assert_logged_out(logged_in, logout_client)


def test_hint_of_another_session_asks_for_confirmation(
    app, logged_in, logout_client, persona
):
    hint = id_token(logged_in, logout_client)
    with app.app_context():
        old_sid = jwt.decode(hint, keys.private_key_set()).claims["sid"]

    assert old_sid
    forget(logged_in)
    select_persona(logged_in, persona)
    params = {
        "id_token_hint": hint,
        "post_logout_redirect_uri": LOGOUT_URI,
        "state": "s",
    }
    res = logged_in.get("/oauth/end-session", params, status=200)
    assert res.forms["end-session"]
    assert is_logged_in(logged_in, logout_client)

    res = res.forms["end-session"].submit("confirm", status=303)
    assert res.location == f"{LOGOUT_URI}?state=s"
    assert_logged_out(logged_in, logout_client)


def test_hint_of_the_current_session_logs_out(app, logged_in, logout_client, persona):
    hint = id_token(logged_in, logout_client)
    select_persona(logged_in, persona)
    params = {"id_token_hint": hint, "post_logout_redirect_uri": LOGOUT_URI}
    logged_in.get("/oauth/end-session", params, status=303)
    assert_logged_out(logged_in, logout_client)


def test_hint_with_a_pairwise_subject(app, logged_in, pairwise_server):
    pairwise_client = make_client(
        app,
        client_id="pairwise-client",
        client_secret="pairwise-secret",
        metadata={
            "scope": "openid",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_basic",
            "subject_type": "pairwise",
            "post_logout_redirect_uris": [LOGOUT_URI],
        },
    )
    params = {
        "id_token_hint": id_token(logged_in, pairwise_client),
        "post_logout_redirect_uri": LOGOUT_URI,
    }
    logged_in.get("/oauth/end-session", params, status=303)


def test_hint_of_a_retired_key_is_accepted(app, logged_in, logout_client):
    hint = id_token(logged_in, logout_client)
    with app.app_context():
        keys.rotate_key("RS256")

    params = {"id_token_hint": hint, "post_logout_redirect_uri": LOGOUT_URI}
    logged_in.get("/oauth/end-session", params, status=303)


def test_hint_of_another_key(logged_in, logout_client, persona):
    id_token(logged_in, logout_client)
    other = ECKey.generate_key("P-256")
    claims = {"iss": "http://localhost", "aud": "logout-client", "sub": persona["sub"]}
    hint = jwt.encode({"alg": "ES256"}, claims, other)
    res = logged_in.get("/oauth/end-session", {"id_token_hint": hint}, status=400)
    assert error_page_code(res) == "invalid_request"
    assert is_logged_in(logged_in, logout_client)


def test_unsigned_hint(logged_in, logout_client):
    hint = unsigned(id_token(logged_in, logout_client))
    params = {"id_token_hint": hint, "post_logout_redirect_uri": LOGOUT_URI}
    logged_in.get("/oauth/end-session", params, status=400)
    assert is_logged_in(logged_in, logout_client)


def test_client_id_must_be_the_audience(logged_in, logout_client, client):
    params = {
        "id_token_hint": id_token(logged_in, logout_client),
        "client_id": client["client_id"],
    }
    logged_in.get("/oauth/end-session", params, status=400)
    assert is_logged_in(logged_in, logout_client)


def test_without_hint_asks_for_confirmation(logged_in, logout_client):
    """After the confirmation, the server redirects to the registered URI."""
    id_token(logged_in, logout_client)
    params = {
        "client_id": "logout-client",
        "post_logout_redirect_uri": LOGOUT_URI,
        "state": "s",
    }
    res = logged_in.get("/oauth/end-session", params)
    assert "Test client" in res.html.select_one("h2").get_text()
    assert is_logged_in(logged_in, logout_client)

    res = res.forms["end-session"].submit("confirm", status=303)
    assert res.location == f"{LOGOUT_URI}?state=s"
    assert_logged_out(logged_in, logout_client)


@pytest.mark.parametrize(
    "params",
    [
        {"client_id": "logout-client"},
        {
            "client_id": "logout-client",
            "post_logout_redirect_uri": "http://other.test/",
        },
        {"post_logout_redirect_uri": LOGOUT_URI},
    ],
    ids=["without-uri", "unregistered-uri", "without-client"],
)
def test_confirmation_without_trusted_uri(logged_in, logout_client, params):
    res = logged_in.get("/oauth/end-session", params)
    res = res.forms["end-session"].submit("confirm", status=200)
    assert res.html.select_one("#logged-out")


def test_confirmation_after_the_persona_left(logged_in, logout_client):
    """A persona forgotten in another tab confirms nothing: no redirection."""
    params = {"client_id": "logout-client", "post_logout_redirect_uri": LOGOUT_URI}
    form = logged_in.get("/oauth/end-session", params).forms["end-session"]
    forget(logged_in)
    res = form.submit("confirm", status=200)
    assert res.html.select_one("#logged-out")


def test_without_persona_no_redirection(testapp, logout_client):
    """Without a persona, nobody confirms: the server does not redirect."""
    params = {"client_id": "logout-client", "post_logout_redirect_uri": LOGOUT_URI}
    res = testapp.get("/oauth/end-session", params, status=200)
    assert res.html.select_one("#logged-out")


def test_confirmation_needs_the_csrf_token(logged_in, logout_client):
    id_token(logged_in, logout_client)
    res = logged_in.post(
        "/oauth/end-session?client_id=logout-client", {"confirm": "Log out"}, status=303
    )
    assert res.location == "http://localhost/oauth/end-session?client_id=logout-client"
    assert is_logged_in(logged_in, logout_client)


def test_unknown_client_on_the_confirmation_page(logged_in):
    res = logged_in.get("/oauth/end-session", {"client_id": "unknown"})
    assert res.forms["end-session"]
    assert "A request asks" in res.html.select_one("h2").get_text()


def test_without_persona_no_confirmation(testapp):
    res = testapp.get("/oauth/end-session", status=200)
    assert res.html.select_one("#logged-out")


def test_post_from_the_relying_party(logged_in, logout_client):
    hint = id_token(logged_in, logout_client)
    res = logged_in.post(
        "/oauth/end-session",
        {"id_token_hint": hint, "post_logout_redirect_uri": LOGOUT_URI, "state": "s"},
        status=303,
    )
    assert res.location.startswith("/oauth/end-session?")
    assert res.follow(status=303).location == f"{LOGOUT_URI}?state=s"


def test_pages_follow_ui_locales(logged_in, testapp):
    res = logged_in.get("/oauth/end-session", {"ui_locales": "fr"})
    assert res.html.select_one("html")["lang"] == "fr"
    res = testapp.get("/oauth/end-session", {"ui_locales": "fr"})
    assert res.html.select_one("html")["lang"] == "fr"


def test_confirmation_page_in_french(logged_in, logout_client):
    id_token(logged_in, logout_client)
    res = logged_in.get(
        "/oauth/end-session", {"client_id": "logout-client", "ui_locales": "fr"}
    )
    assert "demande à vous déconnecter" in res.html.select_one("h2").get_text()
