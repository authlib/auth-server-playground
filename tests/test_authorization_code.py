from urllib.parse import parse_qs
from urllib.parse import urlparse

import pytest
from authlib.common.security import generate_token
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from sqlalchemy import delete
from sqlalchemy import select
from sqlalchemy import update

from auth_server_playground.models import AuthorizationCode
from auth_server_playground.models import Token
from auth_server_playground.models import db
from auth_server_playground.server import AuthorizationCodeGrant
from auth_server_playground.server import RefreshTokenGrant
from tests.conftest import make_client
from tests.utils import CODE_VERIFIER
from tests.utils import REDIRECT_URI
from tests.utils import authorize_url
from tests.utils import basic_auth
from tests.utils import bearer
from tests.utils import callback_params
from tests.utils import consent
from tests.utils import error_page_code
from tests.utils import exchange_code


def code_url(client, **params):
    return authorize_url(
        **{
            "response_type": "code",
            "client_id": client["client_id"],
            "redirect_uri": REDIRECT_URI,
            "scope": "profile",
            "state": "xyz",
            "code_challenge": create_s256_code_challenge(CODE_VERIFIER),
            "code_challenge_method": "S256",
            **params,
        }
    )


def test_authorization_asks_for_a_persona(testapp, client):
    url = code_url(client)
    res = testapp.get(url)
    assert urlparse(res.location).path == "/interaction/persona"

    next_url = urlparse(parse_qs(urlparse(res.location).query)["next"][0])
    assert next_url.path == "/oauth/authorize"
    assert parse_qs(next_url.query) == parse_qs(urlparse(url).query)


def test_consent_page(logged_in, client, persona):
    res = logged_in.get(code_url(client))
    assert "Test client" in res
    assert "profile" in res
    assert "Alice Martin" in res


def test_authorization_code_flow(logged_in, client, persona):
    params = callback_params(consent(logged_in, code_url(client)))
    assert params["state"] == "xyz"

    res = logged_in.post(
        "/oauth/token",
        {
            "grant_type": "authorization_code",
            "code": params["code"],
            "redirect_uri": REDIRECT_URI,
            "code_verifier": CODE_VERIFIER,
        },
        headers=basic_auth(client),
    )
    assert res.json["token_type"] == "Bearer"
    assert res.json["scope"] == "profile"
    assert res.json["refresh_token"]

    res = logged_in.get("/api/resource", headers=bearer(res.json["access_token"]))
    assert res.json["sub"] == persona["sub"]


def test_consent_denied(logged_in, client):
    res = consent(logged_in, code_url(client), accept=False)
    params = callback_params(res)
    assert params["error"] == "access_denied"
    assert params["state"] == "xyz"


def test_authorization_code_is_single_use(logged_in, client):
    params = callback_params(consent(logged_in, code_url(client)))
    data = {
        "grant_type": "authorization_code",
        "code": params["code"],
        "redirect_uri": REDIRECT_URI,
        "code_verifier": CODE_VERIFIER,
    }
    logged_in.post("/oauth/token", data, headers=basic_auth(client))

    res = logged_in.post("/oauth/token", data, headers=basic_auth(client), status=400)
    assert res.json["error"] == "invalid_grant"


def code_token(logged_in, client):
    """Run the code flow and return the code and the token."""
    code = callback_params(consent(logged_in, code_url(client)))["code"]
    return code, exchange_code(logged_in, client, code).json


def refresh(logged_in, client, refresh_token, *, status=200):
    return logged_in.post(
        "/oauth/token",
        {"grant_type": "refresh_token", "refresh_token": refresh_token},
        headers=basic_auth(client),
        status=status,
    )


def reuse_code(logged_in, client, code):
    res = exchange_code(logged_in, client, code, status=400)
    assert res.json["error"] == "invalid_grant"


def test_code_reuse_revokes_the_access_token(logged_in, client):
    code, token = code_token(logged_in, client)
    logged_in.get("/api/resource", headers=bearer(token["access_token"]))

    reuse_code(logged_in, client, code)

    logged_in.get("/api/resource", headers=bearer(token["access_token"]), status=401)


def test_code_reuse_revokes_the_refresh_token(logged_in, client):
    code, token = code_token(logged_in, client)

    reuse_code(logged_in, client, code)

    res = refresh(logged_in, client, token["refresh_token"], status=400)
    assert res.json["error"] == "invalid_grant"


def test_code_reuse_revokes_the_refreshed_tokens(logged_in, client):
    code, token = code_token(logged_in, client)
    refreshed = refresh(logged_in, client, token["refresh_token"]).json
    logged_in.get("/api/resource", headers=bearer(refreshed["access_token"]))

    reuse_code(logged_in, client, code)

    logged_in.get(
        "/api/resource", headers=bearer(refreshed["access_token"]), status=401
    )
    refresh(logged_in, client, refreshed["refresh_token"], status=400)


def test_code_of_another_client_revokes_nothing(app, logged_in, client):
    """Another client cannot use the code, so it cannot revoke its tokens."""
    other = make_client(
        app,
        client_id="other-client",
        client_secret="other-secret",
        metadata={
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )
    code, token = code_token(logged_in, client)

    reuse_code(logged_in, other, code)

    logged_in.get("/api/resource", headers=bearer(token["access_token"]))
    refresh(logged_in, client, token["refresh_token"])


def test_unknown_code_revokes_nothing(logged_in, client):
    _, token = code_token(logged_in, client)

    exchange_code(logged_in, client, "unknown", status=400)

    logged_in.get("/api/resource", headers=bearer(token["access_token"]))
    refresh(logged_in, client, token["refresh_token"])


def test_pkce_is_required_for_public_clients(logged_in, public_client):
    url = code_url(public_client, code_challenge=None, code_challenge_method=None)
    params = callback_params(logged_in.get(url))
    assert params["error"] == "invalid_request"
    assert params["state"] == "xyz"


def test_public_clients_must_send_the_code_verifier(logged_in, public_client):
    params = callback_params(consent(logged_in, code_url(public_client)))

    res = logged_in.post(
        "/oauth/token",
        {
            "grant_type": "authorization_code",
            "client_id": public_client["client_id"],
            "code": params["code"],
            "redirect_uri": REDIRECT_URI,
        },
        status=400,
    )
    assert res.json["error"] == "invalid_request"


def test_wrong_code_verifier(logged_in, client):
    params = callback_params(consent(logged_in, code_url(client)))
    res = logged_in.post(
        "/oauth/token",
        {
            "grant_type": "authorization_code",
            "code": params["code"],
            "redirect_uri": REDIRECT_URI,
            "code_verifier": generate_token(48),
        },
        headers=basic_auth(client),
        status=400,
    )
    assert res.json["error"] == "invalid_grant"


@pytest.mark.parametrize("client_id", ["unknown", None])
@pytest.mark.parametrize("scopes", [None, ["profile"]])
def test_unknown_client(logged_in, configure, client_id, scopes):
    """With or without OpenID Connect, an unknown client gets a 400 error."""
    if scopes:
        configure(metadata={"scopes_supported": scopes})

    url = code_url({"client_id": "unknown"}, client_id=client_id)
    res = logged_in.get(url, status=400)
    assert error_page_code(res) == "invalid_client"


def another_code_token(logged_in, client):
    """Run the code flow again. The consent is remembered."""
    code = callback_params(logged_in.get(code_url(client)))["code"]
    return exchange_code(logged_in, client, code).json


def token_row(app, access_token):
    with app.app_context():
        return db.session.scalars(
            select(Token).filter_by(access_token=access_token)
        ).one()


def grant_is_revoked(app, grant_id):
    with app.app_context():
        tokens = db.session.scalars(select(Token).filter_by(grant_id=grant_id)).all()
        return bool(tokens) and all(
            token.access_token_revoked_at and token.refresh_token_revoked_at
            for token in tokens
        )


def test_refreshed_token_keeps_the_grant(app, logged_in, client):
    _, token = code_token(logged_in, client)
    refreshed = refresh(logged_in, client, token["refresh_token"]).json
    first = token_row(app, token["access_token"])
    assert first.grant_id
    assert token_row(app, refreshed["access_token"]).grant_id == first.grant_id


def test_each_code_starts_a_grant(app, logged_in, client):
    _, first = code_token(logged_in, client)
    second = another_code_token(logged_in, client)
    assert (
        token_row(app, first["access_token"]).grant_id
        != token_row(app, second["access_token"]).grant_id
    )


def test_refresh_token_reuse_revokes_the_grant(app, logged_in, client):
    """Per RFC 9700 §4.14.2, the reuse of a rotated refresh token revokes its grant."""
    _, token = code_token(logged_in, client)
    refreshed = refresh(logged_in, client, token["refresh_token"]).json

    res = refresh(logged_in, client, token["refresh_token"], status=400)

    assert res.json["error"] == "invalid_grant"
    logged_in.get(
        "/api/resource", headers=bearer(refreshed["access_token"]), status=401
    )
    refresh(logged_in, client, refreshed["refresh_token"], status=400)


def test_refresh_token_reuse_spares_the_other_grants(app, logged_in, client):
    _, token = code_token(logged_in, client)
    other = another_code_token(logged_in, client)
    refresh(logged_in, client, token["refresh_token"])

    refresh(logged_in, client, token["refresh_token"], status=400)

    logged_in.get("/api/resource", headers=bearer(other["access_token"]))
    refresh(logged_in, client, other["refresh_token"])


def test_expired_refresh_token_revokes_nothing(app, logged_in, client):
    _, token = code_token(logged_in, client)
    with app.app_context():
        db.session.execute(
            update(Token)
            .filter_by(refresh_token=token["refresh_token"])
            .values({"refresh_token_expires_at": 0})
        )
        db.session.commit()

    refresh(logged_in, client, token["refresh_token"], status=400)

    logged_in.get("/api/resource", headers=bearer(token["access_token"]))


def test_unknown_refresh_token_revokes_nothing(logged_in, client):
    _, token = code_token(logged_in, client)

    refresh(logged_in, client, "unknown", status=400)

    logged_in.get("/api/resource", headers=bearer(token["access_token"]))
    refresh(logged_in, client, token["refresh_token"])


def test_refresh_token_of_another_client_revokes_nothing(app, logged_in, client):
    """Another client cannot use the refresh token, so it cannot revoke its grant."""
    other = make_client(
        app,
        client_id="other-client",
        client_secret="other-secret",
        metadata={
            "grant_types": ["refresh_token"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )
    _, token = code_token(logged_in, client)
    refreshed = refresh(logged_in, client, token["refresh_token"]).json

    refresh(logged_in, other, token["refresh_token"], status=400)

    logged_in.get("/api/resource", headers=bearer(refreshed["access_token"]))
    refresh(logged_in, client, refreshed["refresh_token"])


def test_token_without_grant_is_not_revoked_on_reuse(app, logged_in, client):
    """A token issued before the grant_id column has none."""
    _, token = code_token(logged_in, client)
    refreshed = refresh(logged_in, client, token["refresh_token"]).json
    with app.app_context():
        db.session.execute(update(Token).values({"grant_id": None}))
        db.session.commit()

    refresh(logged_in, client, token["refresh_token"], status=400)

    logged_in.get("/api/resource", headers=bearer(refreshed["access_token"]))


def test_token_without_grant_gets_one_on_refresh(app, logged_in, client):
    _, token = code_token(logged_in, client)
    with app.app_context():
        db.session.execute(update(Token).values({"grant_id": None}))
        db.session.commit()

    refreshed = refresh(logged_in, client, token["refresh_token"]).json

    assert token_row(app, refreshed["access_token"]).grant_id


def test_simultaneous_refresh_revokes_the_grant(app, logged_in, client, monkeypatch):
    """Two requests use the refresh token at once: the other one revokes it first."""
    _, token = code_token(logged_in, client)
    grant_id = token_row(app, token["access_token"]).grant_id
    authenticate = RefreshTokenGrant.authenticate_refresh_token

    def authenticate_then_lose(self, refresh_token):
        found = authenticate(self, refresh_token)
        db.session.execute(
            update(Token).filter_by(id=found.id).values({"refresh_token_revoked_at": 1})
        )
        db.session.commit()
        return found

    monkeypatch.setattr(
        RefreshTokenGrant, "authenticate_refresh_token", authenticate_then_lose
    )

    res = refresh(logged_in, client, token["refresh_token"], status=400)

    assert res.json["error"] == "invalid_grant"
    assert grant_is_revoked(app, grant_id)


def test_simultaneous_refresh_without_rotation(app, logged_in, client, configure):
    """Without rotation, the refresh token stays valid for both requests."""
    configure(settings={"refresh_token_rotation": False})
    _, token = code_token(logged_in, client)
    first = refresh(logged_in, client, token["refresh_token"]).json
    second = refresh(logged_in, client, token["refresh_token"]).json
    logged_in.get("/api/resource", headers=bearer(first["access_token"]))
    logged_in.get("/api/resource", headers=bearer(second["access_token"]))


def test_code_used_before_the_token_is_saved(app, logged_in, client, monkeypatch):
    """Another request deletes the code while this one issues its token."""
    code = callback_params(consent(logged_in, code_url(client)))["code"]
    query = AuthorizationCodeGrant.query_authorization_code

    def query_then_lose(self, code, client):
        found = query(self, code, client)
        # The row is gone when the token is saved, as if another request
        # deleted it in the meantime.
        db.session.execute(
            delete(AuthorizationCode).filter_by(id=found.id),
            execution_options={"synchronize_session": False},
        )
        return found

    monkeypatch.setattr(
        AuthorizationCodeGrant, "query_authorization_code", query_then_lose
    )

    res = exchange_code(logged_in, client, code, status=400)

    assert res.json["error"] == "invalid_grant"
    with app.app_context():
        tokens = db.session.scalars(
            select(Token).filter_by(authorization_code=code)
        ).all()
        assert tokens
        assert all(token.access_token_revoked_at for token in tokens)


def test_code_used_during_the_deletion(app, logged_in, client, monkeypatch):
    """Another request deletes the code between its reload and its deletion."""
    code = callback_params(consent(logged_in, code_url(client)))["code"]
    expunge = db.session.expunge

    def expunge_then_lose(instance):
        expunge(instance)
        db.session.execute(delete(AuthorizationCode).filter_by(id=instance.id))

    monkeypatch.setattr(db.session, "expunge", expunge_then_lose)

    res = exchange_code(logged_in, client, code, status=400)

    assert res.json["error"] == "invalid_grant"
    with app.app_context():
        tokens = db.session.scalars(
            select(Token).filter_by(authorization_code=code)
        ).all()
        assert tokens
        assert all(token.access_token_revoked_at for token in tokens)
