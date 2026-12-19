import json

import pytest
from authlib.oidc.core.grants.util import create_half_hash

from tests.conftest import make_client
from tests.test_authorization_code import reuse_code
from tests.test_request_object import REQUEST_URI
from tests.test_request_object import request_claims
from tests.test_request_object import request_uri_url
from tests.test_request_object import serve
from tests.utils import REDIRECT_URI
from tests.utils import basic_auth
from tests.utils import bearer
from tests.utils import callback_params
from tests.utils import consent
from tests.utils import decode_id_token
from tests.utils import exchange_code
from tests.utils import oidc_url

pytestmark = pytest.mark.filterwarnings("ignore::joserfc.errors.SecurityWarning")


def hybrid_params(testapp, client, response_type, **params):
    res = consent(testapp, oidc_url(client, response_type=response_type, **params))
    return callback_params(res, fragment=True)


def test_code_and_id_token(logged_in, hybrid_client):
    params = hybrid_params(logged_in, hybrid_client, "code id_token")
    assert "access_token" not in params
    claims = decode_id_token(logged_in, params["id_token"]).claims
    assert claims["c_hash"] == create_half_hash(params["code"], "RS256").decode()
    assert "name" not in claims
    token = exchange_code(logged_in, hybrid_client, params["code"]).json
    assert "access_token" in token
    assert "name" not in decode_id_token(logged_in, token["id_token"]).claims


def test_code_and_token(logged_in, hybrid_client):
    params = hybrid_params(logged_in, hybrid_client, "code token")
    assert "id_token" not in params
    res = logged_in.get("/api/resource", headers=bearer(params["access_token"]))
    assert res.status_int == 200


def test_code_id_token_and_token(logged_in, hybrid_client):
    params = hybrid_params(logged_in, hybrid_client, "code id_token token")
    claims = decode_id_token(logged_in, params["id_token"]).claims
    assert claims["c_hash"] == create_half_hash(params["code"], "RS256").decode()
    assert (
        claims["at_hash"] == create_half_hash(params["access_token"], "RS256").decode()
    )
    assert "name" not in claims


def test_nonce_is_required(logged_in, hybrid_client):
    res = logged_in.get(
        oidc_url(hybrid_client, response_type="code id_token", nonce=None)
    )
    assert callback_params(res, fragment=True)["error"] == "invalid_request"


def test_nonce_replay_is_refused(logged_in, hybrid_client):
    hybrid_params(logged_in, hybrid_client, "code id_token", nonce="same")
    res = logged_in.get(
        oidc_url(hybrid_client, response_type="code id_token", nonce="same")
    )
    assert callback_params(res, fragment=True)["error"] == "invalid_request"


def test_pkce_is_required_for_all(logged_in, hybrid_client, configure):
    configure(settings={"pkce_required": "all"})
    res = logged_in.get(
        oidc_url(
            hybrid_client,
            response_type="code id_token",
            code_challenge=None,
            code_challenge_method=None,
        )
    )
    assert callback_params(res, fragment=True)["error"] == "invalid_request"


def test_pkce_for_public_clients_only(logged_in, hybrid_client, configure):
    configure(settings={"pkce_required": "public"})
    params = hybrid_params(
        logged_in,
        hybrid_client,
        "code id_token",
        code_challenge=None,
        code_challenge_method=None,
    )
    res = logged_in.post(
        "/oauth/token",
        {
            "grant_type": "authorization_code",
            "code": params["code"],
            "redirect_uri": REDIRECT_URI,
        },
        headers=basic_auth(hybrid_client),
    )
    assert "access_token" in res.json


def token_with_verifier(testapp, client, code, verifier):
    """Exchange a code with this code_verifier. None leaves it out."""
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI,
    }
    if verifier is not None:
        data["code_verifier"] = verifier

    return testapp.post(
        "/oauth/token", data, headers=basic_auth(client), status=400
    ).json


def test_hybrid_code_needs_the_code_verifier(logged_in, hybrid_client):
    params = hybrid_params(logged_in, hybrid_client, "code id_token")
    error = token_with_verifier(logged_in, hybrid_client, params["code"], None)
    assert error["error"] == "invalid_request"

    # The consent is remembered: the second request redirects at once.
    res = logged_in.get(oidc_url(hybrid_client, response_type="code id_token"))
    params = callback_params(res, fragment=True)
    error = token_with_verifier(logged_in, hybrid_client, params["code"], "wrong" * 10)
    assert error["error"] == "invalid_grant"


def test_code_reuse_revokes_the_front_channel_token(logged_in, hybrid_client):
    params = hybrid_params(logged_in, hybrid_client, "code token")
    exchange_code(logged_in, hybrid_client, params["code"])

    reuse_code(logged_in, hybrid_client, params["code"])

    logged_in.get("/api/resource", headers=bearer(params["access_token"]), status=401)


def test_hybrid_code_without_the_code_response_type(
    logged_in, hybrid_client, configure
):
    configure(metadata={"response_types_supported": ["code id_token"]})
    params = hybrid_params(logged_in, hybrid_client, "code id_token")
    exchange_code(logged_in, hybrid_client, params["code"])


def test_hybrid_with_form_post(logged_in, hybrid_client):
    res = consent(
        logged_in,
        oidc_url(
            hybrid_client, response_type="code id_token", response_mode="form_post"
        ),
    )
    fields = {field["name"]: field["value"] for field in res.html.select("form input")}
    assert {"code", "id_token", "state"} <= fields.keys()


def test_denied_consent(logged_in, hybrid_client):
    res = consent(
        logged_in, oidc_url(hybrid_client, response_type="code id_token"), accept=False
    )
    assert callback_params(res, fragment=True)["error"] == "access_denied"


def test_request_uri_document_changed(
    logged_in, app, hybrid_client, outbound_urls, configure
):
    configure(metadata={"request_uri_parameter_supported": True})
    client = make_client(
        app,
        client_id="hybrid-request-uri-client",
        client_secret="hybrid-secret",
        metadata={
            "scope": "openid profile",
            "grant_types": ["authorization_code", "implicit"],
            "response_types": ["code id_token"],
            "token_endpoint_auth_method": "client_secret_basic",
            "request_uris": [REQUEST_URI],
        },
    )
    claims = request_claims(client, response_type="code id_token")
    serve(outbound_urls, claims)
    form = logged_in.get(request_uri_url(client)).forms["consent"]
    serve(outbound_urls, {**claims, "nonce": "another-nonce"})
    params = callback_params(form.submit("accept"), fragment=True)
    assert params["error"] == "invalid_request_uri"


def test_claims_parameter_at_userinfo(logged_in, hybrid_client):
    claims_request = {"userinfo": {"name": None}}
    params = hybrid_params(
        logged_in,
        hybrid_client,
        "code token",
        scope="openid",
        claims=json.dumps(claims_request),
    )
    userinfo = logged_in.get(
        "/oauth/userinfo", headers=bearer(params["access_token"])
    ).json
    assert userinfo["name"] == "Alice Martin"


def test_refresh_token_reuse_revokes_the_front_channel_token(
    app, logged_in, oidc_flows
):
    """The access token of the fragment belongs to the grant of the code."""
    client = make_client(
        app,
        client_id="hybrid-refresh-client",
        client_secret="hybrid-refresh-secret",
        metadata={
            "scope": "openid profile",
            "grant_types": ["authorization_code", "implicit", "refresh_token"],
            "response_types": ["code token"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )
    params = hybrid_params(logged_in, client, "code token")
    token = exchange_code(logged_in, client, params["code"]).json
    refresh = {"grant_type": "refresh_token", "refresh_token": token["refresh_token"]}
    logged_in.post("/oauth/token", refresh, headers=basic_auth(client))

    logged_in.post("/oauth/token", refresh, headers=basic_auth(client), status=400)

    logged_in.get("/api/resource", headers=bearer(params["access_token"]), status=401)
