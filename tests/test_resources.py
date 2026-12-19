from tests.utils import basic_auth
from tests.utils import bearer
from tests.utils import client_credentials_token
from tests.utils import password_token


def test_resource_needs_a_token(testapp):
    res = testapp.get("/api/resource", status=401)
    assert res.headers["WWW-Authenticate"] == "Bearer"


def test_resource_rejects_an_unknown_token(testapp):
    res = testapp.get("/api/resource", headers=bearer("unknown"), status=401)
    assert res.json["error"] == "invalid_token"


def test_revocation(testapp, client):
    token = client_credentials_token(testapp, client).json
    testapp.get("/api/resource", headers=bearer(token["access_token"]))

    testapp.post(
        "/oauth/revoke",
        {"token": token["access_token"], "token_type_hint": "access_token"},
        headers=basic_auth(client),
    )

    testapp.get("/api/resource", headers=bearer(token["access_token"]), status=401)


def refresh(testapp, client, refresh_token):
    return testapp.post(
        "/oauth/token",
        {"grant_type": "refresh_token", "refresh_token": refresh_token},
        headers=basic_auth(client),
    ).json


def revoke(testapp, client, token):
    testapp.post("/oauth/revoke", {"token": token}, headers=basic_auth(client))


def test_refresh_token_revocation_revokes_its_grant(
    testapp, client, persona, legacy_grants, configure
):
    """Per RFC 7009 §2.1, the access tokens of the grant are revoked too."""
    configure(settings={"refresh_token_rotation": False})
    first = password_token(testapp, client, persona).json
    second = refresh(testapp, client, first["refresh_token"])
    third = refresh(testapp, client, first["refresh_token"])

    revoke(testapp, client, first["refresh_token"])

    for token in (first, second, third):
        testapp.get("/api/resource", headers=bearer(token["access_token"]), status=401)


def test_access_token_revocation_spares_its_grant(
    testapp, client, persona, legacy_grants
):
    first = password_token(testapp, client, persona).json
    second = refresh(testapp, client, first["refresh_token"])

    revoke(testapp, client, first["access_token"])

    testapp.get("/api/resource", headers=bearer(second["access_token"]))
