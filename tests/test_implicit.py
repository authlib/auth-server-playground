import json

from authlib.oidc.core.grants.util import create_half_hash

from auth_server_playground.personas import COMPLETE_SUB
from tests.utils import bearer
from tests.utils import callback_params
from tests.utils import consent
from tests.utils import decode_id_token
from tests.utils import implicit_url


def implicit_params(testapp, client, **params):
    res = consent(testapp, implicit_url(client, **params))
    return callback_params(res, fragment=True)


def test_id_token_only(logged_in, implicit_client):
    params = implicit_params(
        logged_in, implicit_client, response_type="id_token", nonce="n-1"
    )
    assert params["state"] == "xyz"
    assert "access_token" not in params
    claims = decode_id_token(logged_in, params["id_token"]).claims
    assert claims["aud"] == "implicit-client"
    assert claims["sub"] == COMPLETE_SUB
    assert claims["nonce"] == "n-1"
    # Per OIDC Core §5.4, without access token the scope claims are in the ID token.
    assert claims["name"] == "Alice Martin"
    assert "at_hash" not in claims


def test_id_token_and_token(logged_in, implicit_client):
    params = implicit_params(logged_in, implicit_client)
    assert params["token_type"].lower() == "bearer"
    claims = decode_id_token(logged_in, params["id_token"]).claims
    assert (
        claims["at_hash"] == create_half_hash(params["access_token"], "RS256").decode()
    )
    assert "name" not in claims
    userinfo = logged_in.get(
        "/oauth/userinfo", headers=bearer(params["access_token"])
    ).json
    assert userinfo["sub"] == COMPLETE_SUB
    assert userinfo["name"] == "Alice Martin"


def test_no_refresh_token(logged_in, implicit_client):
    assert "refresh_token" not in implicit_params(logged_in, implicit_client)


def test_nonce_is_required(logged_in, implicit_client):
    res = logged_in.get(implicit_url(implicit_client, nonce=None))
    assert callback_params(res, fragment=True)["error"] == "invalid_request"


def test_openid_scope_is_required(logged_in, implicit_client):
    res = logged_in.get(implicit_url(implicit_client, scope="profile"))
    assert callback_params(res, fragment=True)["error"] == "invalid_scope"


def test_nonce_replay_is_not_checked(logged_in, implicit_client):
    implicit_params(logged_in, implicit_client, nonce="same")
    res = logged_in.get(implicit_url(implicit_client, nonce="same"))
    assert "id_token" in callback_params(res, fragment=True)


def test_prompt_none_without_session(testapp, implicit_client):
    res = testapp.get(implicit_url(implicit_client, prompt="none"))
    assert callback_params(res, fragment=True)["error"] == "login_required"


def test_id_token_in_the_query_is_refused(logged_in, implicit_client):
    res = logged_in.get(implicit_url(implicit_client, response_mode="query"))
    assert callback_params(res, fragment=True)["error"] == "invalid_request"


def test_implicit_with_form_post(logged_in, implicit_client):
    res = consent(logged_in, implicit_url(implicit_client, response_mode="form_post"))
    fields = {field["name"]: field["value"] for field in res.html.select("form input")}
    assert "id_token" in fields
    assert "access_token" in fields


def test_claims_parameter_at_userinfo(logged_in, implicit_client):
    claims_request = {"userinfo": {"email": None}}
    params = implicit_params(
        logged_in,
        implicit_client,
        scope="openid",
        claims=json.dumps(claims_request),
    )
    userinfo = logged_in.get(
        "/oauth/userinfo", headers=bearer(params["access_token"])
    ).json
    assert "email" in userinfo


def test_unlisted_response_type(logged_in, implicit_client, configure):
    configure(metadata={"response_types_supported": ["code", "id_token"]})
    res = logged_in.get(implicit_url(implicit_client))
    assert "unsupported_response_type" in res.location
    params = implicit_params(logged_in, implicit_client, response_type="id_token")
    assert "id_token" in params


def test_unlisted_token_response_type(
    logged_in, public_client, legacy_grants, configure
):
    configure(metadata={"response_types_supported": ["code", "id_token"]})
    res = logged_in.get(
        implicit_url(public_client, response_type="token", scope="profile")
    )
    assert "unsupported_response_type" in res.location


def test_oauth_implicit_flow_without_openid(logged_in, public_client, legacy_grants):
    res = consent(
        logged_in,
        implicit_url(public_client, response_type="token", scope="profile", nonce=None),
    )
    assert "access_token" in callback_params(res, fragment=True)
