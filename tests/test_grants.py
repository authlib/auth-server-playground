from tests.conftest import make_client
from tests.utils import REDIRECT_URI
from tests.utils import authorize_url
from tests.utils import basic_auth
from tests.utils import bearer
from tests.utils import callback_params
from tests.utils import consent
from tests.utils import password_token


def test_password_grant(testapp, client, persona, legacy_grants):
    res = password_token(testapp, client, persona)
    assert res.json["token_type"] == "Bearer"
    assert res.json["refresh_token"]

    res = testapp.get("/api/resource", headers=bearer(res.json["access_token"]))
    assert res.json["sub"] == persona["sub"]


def test_password_grant_accepts_any_password(testapp, client, persona, legacy_grants):
    password_token(testapp, client, persona, password="")


def test_password_grant_unknown_user(testapp, client, persona, legacy_grants):
    res = password_token(testapp, client, persona, username="unknown", status=400)
    # Per RFC 6749 §5.2, invalid resource owner credentials give invalid_grant.
    assert res.json["error"] == "invalid_grant"


def test_password_grant_without_the_refresh_token_grant(
    app, testapp, persona, legacy_grants
):
    client = make_client(
        app,
        client_id="password-client",
        client_secret="password-secret",
        metadata={
            "grant_types": ["password"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )
    res = password_token(testapp, client, persona)
    assert "refresh_token" not in res.json


def test_client_credentials_grant(testapp, client):
    res = testapp.post(
        "/oauth/token",
        {"grant_type": "client_credentials", "scope": "profile"},
        headers=basic_auth(client),
    )
    assert res.json["token_type"] == "Bearer"
    assert "refresh_token" not in res.json


def test_wrong_client_secret(testapp, client):
    res = testapp.post(
        "/oauth/token",
        {"grant_type": "client_credentials"},
        headers=basic_auth({**client, "client_secret": "wrong"}),
        status=401,
    )
    assert res.json["error"] == "invalid_client"


def test_refresh_token_grant(testapp, client, persona, legacy_grants):
    first = password_token(testapp, client, persona).json

    res = testapp.post(
        "/oauth/token",
        {"grant_type": "refresh_token", "refresh_token": first["refresh_token"]},
        headers=basic_auth(client),
    )
    second = res.json
    assert second["access_token"] != first["access_token"]

    testapp.get("/api/resource", headers=bearer(second["access_token"]))
    testapp.get("/api/resource", headers=bearer(first["access_token"]), status=401)

    res = testapp.post(
        "/oauth/token",
        {"grant_type": "refresh_token", "refresh_token": first["refresh_token"]},
        headers=basic_auth(client),
        status=400,
    )
    assert res.json["error"] == "invalid_grant"


def test_implicit_grant(logged_in, public_client, persona, legacy_grants):
    url = authorize_url(
        response_type="token",
        client_id=public_client["client_id"],
        redirect_uri=REDIRECT_URI,
        scope="profile",
        state="xyz",
    )
    params = callback_params(consent(logged_in, url), fragment=True)
    assert params["state"] == "xyz"
    assert "refresh_token" not in params

    res = logged_in.get("/api/resource", headers=bearer(params["access_token"]))
    assert res.json["sub"] == persona["sub"]


def test_password_refresh_token_reuse_revokes_the_grant(
    testapp, client, persona, legacy_grants
):
    """Per RFC 9700 §4.14.2, a password grant is revoked like a code grant."""
    first = password_token(testapp, client, persona).json
    res = testapp.post(
        "/oauth/token",
        {"grant_type": "refresh_token", "refresh_token": first["refresh_token"]},
        headers=basic_auth(client),
    )
    second = res.json

    testapp.post(
        "/oauth/token",
        {"grant_type": "refresh_token", "refresh_token": first["refresh_token"]},
        headers=basic_auth(client),
        status=400,
    )

    testapp.get("/api/resource", headers=bearer(second["access_token"]), status=401)
