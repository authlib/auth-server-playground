import logging
import socket

import httpx2
import pytest
from flask import session
from joserfc import jwt
from sqlalchemy import select

from auth_server_playground import backchannel
from auth_server_playground import keys
from auth_server_playground import outbound
from auth_server_playground.interaction import SESSION_LOGOUT_CLIENTS
from auth_server_playground.interaction import SESSION_PERSONA
from auth_server_playground.interaction import SESSION_SID
from auth_server_playground.interaction import act_as
from auth_server_playground.interaction import end_browser_session
from auth_server_playground.models import Client
from auth_server_playground.models import Persona
from auth_server_playground.models import db
from auth_server_playground.store import delete_client
from tests.conftest import make_client
from tests.utils import callback_params
from tests.utils import consent
from tests.utils import csrf_token
from tests.utils import decode_id_token
from tests.utils import exchange_code
from tests.utils import forget
from tests.utils import implicit_url
from tests.utils import oidc_url
from tests.utils import select_persona
from tests.utils import session_of

BACKCHANNEL_URI = "https://client.test/backchannel"
LOGOUT_URI = "http://client.test/logged-out"
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
#: The real transport factory, before outbound_urls replaces it.
REAL_MAKE_TRANSPORT = outbound.make_transport


@pytest.fixture(autouse=True)
def no_network(outbound_urls):
    """Answer the logout tokens with a fake transport, never the network."""
    return outbound_urls


def authorize(testapp, url):
    """Open the authorization URL, and consent if the server asks."""
    res = testapp.get(url)
    if "consent" in res.forms:
        res = res.forms["consent"].submit("accept")

    return res


def code_flow(testapp, client):
    """Run the code flow, and return the raw ID token."""
    code = callback_params(authorize(testapp, oidc_url(client)))["code"]
    return exchange_code(testapp, client, code).json["id_token"]


def code_id_token(testapp, client):
    """Run the code flow, and return the ID token claims."""
    return decode_id_token(testapp, code_flow(testapp, client)).claims


def implicit_id_token(testapp, client):
    """Run the implicit flow with consent, and return the ID token claims."""
    res = consent(testapp, implicit_url(client))
    id_token = callback_params(res, fragment=True)["id_token"]
    return decode_id_token(testapp, id_token).claims


def test_code_flow_id_token_has_a_sid(logged_in, client):
    assert code_id_token(logged_in, client)["sid"]


def test_implicit_id_token_has_a_sid(logged_in, implicit_client):
    assert implicit_id_token(logged_in, implicit_client)["sid"]


@pytest.mark.parametrize("response_type", ["code id_token", "code id_token token"])
def test_hybrid_id_tokens_share_the_sid(logged_in, hybrid_client, response_type):
    res = consent(logged_in, oidc_url(hybrid_client, response_type=response_type))
    params = callback_params(res, fragment=True)
    front = decode_id_token(logged_in, params["id_token"]).claims
    token = exchange_code(logged_in, hybrid_client, params["code"]).json
    back = decode_id_token(logged_in, token["id_token"]).claims
    assert front["sid"]
    assert front["sid"] == back["sid"]


def test_same_session_same_sid(logged_in, client):
    first = code_id_token(logged_in, client)["sid"]
    assert code_id_token(logged_in, client)["sid"] == first


def test_reauthentication_keeps_the_sid(logged_in, client, persona):
    first = code_id_token(logged_in, client)["sid"]
    select_persona(logged_in, persona)
    assert code_id_token(logged_in, client)["sid"] == first


def test_another_persona_gets_a_new_sid(logged_in, client, other_persona):
    first = code_id_token(logged_in, client)["sid"]
    select_persona(logged_in, other_persona)
    assert code_id_token(logged_in, client)["sid"] != first


def test_forget_gives_a_new_sid(logged_in, client, persona):
    first = code_id_token(logged_in, client)["sid"]
    forget(logged_in)
    select_persona(logged_in, persona)
    assert code_id_token(logged_in, client)["sid"] != first


def test_no_sid_without_the_setting(logged_in, client, configure):
    configure(settings={"backchannel_logout_enabled": False})
    assert "sid" not in code_id_token(logged_in, client)


def test_no_sid_without_the_setting_in_the_implicit_flow(
    logged_in, implicit_client, configure
):
    configure(settings={"backchannel_logout_enabled": False})
    assert "sid" not in implicit_id_token(logged_in, implicit_client)


def update_metadata(app, client, values):
    """Add the values to the metadata of the client, and return the client."""
    with app.app_context():
        stored = db.session.scalars(
            select(Client).filter_by(client_id=client["client_id"])
        ).one()
        stored.set_client_metadata({**stored.client_metadata, **values})
        db.session.commit()

    return client


def add_backchannel_uri(app, client):
    """Give the client a backchannel_logout_uri that requires a sid."""
    return update_metadata(
        app,
        client,
        {
            "backchannel_logout_uri": BACKCHANNEL_URI,
            "backchannel_logout_session_required": True,
        },
    )


@pytest.fixture
def notified_client(app, client):
    return add_backchannel_uri(app, client)


@pytest.fixture
def notified_implicit_client(app, implicit_client):
    return add_backchannel_uri(app, implicit_client)


@pytest.fixture
def notified_hybrid_client(app, hybrid_client):
    return add_backchannel_uri(app, hybrid_client)


def logout_clients(app, testapp):
    return session_of(app, testapp).get(SESSION_LOGOUT_CLIENTS)


def test_new_session_has_no_client(app, logged_in):
    assert logout_clients(app, logged_in) == []


def test_code_flow_remembers_the_client_once(app, logged_in, notified_client):
    code_id_token(logged_in, notified_client)
    code_id_token(logged_in, notified_client)
    assert logout_clients(app, logged_in) == [notified_client["client_id"]]


def test_client_without_backchannel_uri_is_not_remembered(app, logged_in, client):
    assert code_id_token(logged_in, client)["sid"]
    assert logout_clients(app, logged_in) == []


def test_implicit_flow_remembers_the_client(app, logged_in, notified_implicit_client):
    implicit_id_token(logged_in, notified_implicit_client)
    assert logout_clients(app, logged_in) == [notified_implicit_client["client_id"]]


def test_implicit_client_without_backchannel_uri_is_not_remembered(
    app, logged_in, implicit_client
):
    assert implicit_id_token(logged_in, implicit_client)["sid"]
    assert logout_clients(app, logged_in) == []


def test_hybrid_flow_without_id_token_remembers_the_client(
    app, logged_in, notified_hybrid_client
):
    authorize(logged_in, oidc_url(notified_hybrid_client, response_type="code token"))
    assert logout_clients(app, logged_in) == [notified_hybrid_client["client_id"]]


def test_denied_implicit_consent_remembers_nothing(
    app, logged_in, notified_implicit_client
):
    res = consent(logged_in, implicit_url(notified_implicit_client), accept=False)
    assert callback_params(res, fragment=True)["error"] == "access_denied"
    assert logout_clients(app, logged_in) == []


def test_oauth_flow_remembers_nothing(app, logged_in, notified_client):
    authorize(logged_in, oidc_url(notified_client, scope="profile"))
    assert logout_clients(app, logged_in) == []


def test_denied_consent_remembers_nothing(app, logged_in, notified_client):
    res = consent(logged_in, oidc_url(notified_client), accept=False)
    assert callback_params(res)["error"] == "access_denied"
    assert logout_clients(app, logged_in) == []


def test_clients_are_remembered_without_the_setting(
    app, logged_in, notified_client, configure
):
    configure(settings={"backchannel_logout_enabled": False})
    code_id_token(logged_in, notified_client)
    assert logout_clients(app, logged_in) == [notified_client["client_id"]]


def test_another_persona_forgets_the_clients(
    app, logged_in, notified_client, other_persona
):
    code_id_token(logged_in, notified_client)
    select_persona(logged_in, other_persona)
    assert logout_clients(app, logged_in) == []


def test_reauthentication_keeps_the_clients(app, logged_in, notified_client, persona):
    code_id_token(logged_in, notified_client)
    select_persona(logged_in, persona)
    assert logout_clients(app, logged_in) == [notified_client["client_id"]]


def test_forget_clears_the_session(app, logged_in, notified_client):
    code_id_token(logged_in, notified_client)
    forget(logged_in)
    session = session_of(app, logged_in)
    assert SESSION_SID not in session
    assert SESSION_LOGOUT_CLIENTS not in session


def remove_sid(app, testapp):
    """Make the session cookie look like one from before back-channel logout."""
    data = session_of(app, testapp)
    del data[SESSION_SID]
    serializer = app.session_interface.get_signing_serializer(app)
    (cookie,) = (
        cookie
        for cookie in testapp.cookiejar
        if cookie.name == app.config["SESSION_COOKIE_NAME"]
    )
    cookie.value = serializer.dumps(data)
    assert SESSION_SID not in session_of(app, testapp)


def test_session_without_sid_gets_one(app, logged_in, client, persona):
    remove_sid(app, logged_in)
    select_persona(logged_in, persona)
    assert code_id_token(logged_in, client)["sid"]


def test_session_without_sid_must_select_a_persona(app, logged_in, client, persona):
    remove_sid(app, logged_in)
    res = logged_in.get(oidc_url(client))
    assert res.location.startswith("/interaction/persona")
    assert SESSION_PERSONA not in session_of(app, logged_in)
    res = logged_in.get(oidc_url(client, prompt="none"))
    assert callback_params(res)["error"] == "login_required"
    select_persona(logged_in, persona)
    assert code_id_token(logged_in, client)["sid"]


def test_session_without_sid_gets_one_without_reading_the_persona(
    app, logged_in, persona
):
    remove_sid(app, logged_in)
    with app.test_request_context():
        session[SESSION_PERSONA] = persona["id"]
        act_as(persona["id"])
        assert session[SESSION_SID]


def logout_token(app, outbound_urls):
    """Return the header and the claims of the only posted logout token."""
    [(url, form)] = outbound_urls.posted
    assert url == BACKCHANNEL_URI
    with app.app_context():
        token = jwt.decode(form["logout_token"], keys.private_key_set())

    return token.header, token.claims


def flashes(res, category):
    """Return the flash messages of the category, without their title."""
    articles = res.html.select(f'main > article[data-type="{category}"]')
    for article in articles:
        article.strong.decompose()

    return [article.get_text(" ", strip=True) for article in articles]


def test_forget_notifies_the_client(app, logged_in, notified_client, outbound_urls):
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(200)
    id_token = code_id_token(logged_in, notified_client)
    res = forget(logged_in).follow()
    header, claims = logout_token(app, outbound_urls)
    with app.app_context():
        assert header["kid"] == keys.active_kid("RS256")

    assert header["typ"] == "logout+jwt"
    assert claims["iss"] == "http://localhost"
    assert claims["aud"] == notified_client["client_id"]
    assert claims["sub"] == id_token["sub"]
    assert claims["sid"] == id_token["sid"]
    assert claims["events"] == {BACKCHANNEL_EVENT: {}}
    assert {"iat", "exp", "jti"} <= claims.keys()
    assert "nonce" not in claims
    assert flashes(res, "success") == [
        "Back-channel logout sent to Test client: HTTP 200."
    ]


def test_another_persona_notifies_the_client(
    app, logged_in, notified_client, outbound_urls, persona, other_persona
):
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(204)
    id_token = code_id_token(logged_in, notified_client)
    res = select_persona(logged_in, other_persona).follow()
    _, claims = logout_token(app, outbound_urls)
    assert claims["sub"] == persona["sub"]
    assert claims["sid"] == id_token["sid"]
    assert flashes(res, "success") == [
        "Back-channel logout sent to Test client: HTTP 204."
    ]


def test_reauthentication_notifies_nobody(
    logged_in, notified_client, outbound_urls, persona
):
    code_id_token(logged_in, notified_client)
    select_persona(logged_in, persona)
    assert outbound_urls.posted == []


def test_end_session_notifies_the_client(
    app, logged_in, notified_client, outbound_urls
):
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(200)
    hint = code_flow(logged_in, notified_client)
    res = logged_in.get("/oauth/end-session", {"id_token_hint": hint}, status=200)
    assert logout_token(app, outbound_urls)
    items = res.html.select("#logout-results li")
    assert [item["data-type"] for item in items] == ["success"]
    assert items[0].get_text(strip=True) == "Test client: HTTP 200."


def test_end_session_shows_the_failures(logged_in, notified_client, outbound_urls):
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(500)
    hint = code_flow(logged_in, notified_client)
    res = logged_in.get("/oauth/end-session", {"id_token_hint": hint}, status=200)
    items = res.html.select("#logout-results li")
    assert [item["data-type"] for item in items] == ["error"]
    assert items[0].get_text(strip=True) == "Test client: failed, HTTP 500."


def test_end_session_without_client_lists_nothing(logged_in, client):
    hint = code_flow(logged_in, client)
    res = logged_in.get("/oauth/end-session", {"id_token_hint": hint}, status=200)
    assert res.html.select_one("#logged-out")
    assert res.html.select_one("#logout-results") is None


def test_end_session_with_redirection_logs_the_result(
    app, logged_in, notified_client, outbound_urls, caplog
):
    update_metadata(app, notified_client, {"post_logout_redirect_uris": [LOGOUT_URI]})
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(400)
    hint = code_flow(logged_in, notified_client)
    params = {"id_token_hint": hint, "post_logout_redirect_uri": LOGOUT_URI}
    res = logged_in.get("/oauth/end-session", params, status=303)
    assert res.location == LOGOUT_URI
    assert [(record.levelno, record.getMessage()) for record in caplog.records] == [
        (logging.WARNING, f"Back-channel logout to {BACKCHANNEL_URI}: HTTP 400")
    ]


def test_end_session_with_redirection_logs_the_success(
    app, logged_in, notified_client, outbound_urls, caplog
):
    update_metadata(app, notified_client, {"post_logout_redirect_uris": [LOGOUT_URI]})
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(204)
    hint = code_flow(logged_in, notified_client)
    params = {"id_token_hint": hint, "post_logout_redirect_uri": LOGOUT_URI}
    logged_in.get("/oauth/end-session", params, status=303)
    assert [(record.levelno, record.getMessage()) for record in caplog.records] == [
        (logging.INFO, f"Back-channel logout to {BACKCHANNEL_URI}: HTTP 204")
    ]


def test_pairwise_sub(app, logged_in, pairwise_server, outbound_urls, persona):
    pairwise_client = add_backchannel_uri(
        app,
        make_client(
            app,
            client_id="pairwise-client",
            client_secret="pairwise-secret",
            metadata={
                "scope": "openid",
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_basic",
                "subject_type": "pairwise",
            },
        ),
    )
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(200)
    id_token = code_id_token(logged_in, pairwise_client)
    forget(logged_in)
    _, claims = logout_token(app, outbound_urls)
    assert claims["sub"] == id_token["sub"]
    assert claims["sub"] != persona["sub"]


def test_client_algorithm_signs_the_token(
    app, logged_in, notified_client, outbound_urls, configure
):
    configure(metadata={"id_token_signing_alg_values_supported": ["RS256", "ES256"]})
    update_metadata(app, notified_client, {"id_token_signed_response_alg": "ES256"})
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(200)
    code_id_token(logged_in, notified_client)
    forget(logged_in)
    header, _ = logout_token(app, outbound_urls)
    with app.app_context():
        assert header["kid"] == keys.active_kid("ES256")

    assert header["alg"] == "ES256"


def test_unsigned_id_tokens_give_rs256_logout_tokens(
    app, logged_in, notified_client, outbound_urls, configure
):
    configure(metadata={"id_token_signing_alg_values_supported": ["RS256", "none"]})
    update_metadata(app, notified_client, {"id_token_signed_response_alg": "none"})
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(200)
    authorize(logged_in, oidc_url(notified_client))
    forget(logged_in)
    header, _ = logout_token(app, outbound_urls)
    assert header["alg"] == "RS256"


def test_algorithm_without_key_is_shown(
    app, logged_in, notified_client, outbound_urls, configure
):
    configure(metadata={"id_token_signing_alg_values_supported": ["RS256", "ES256"]})
    update_metadata(app, notified_client, {"id_token_signed_response_alg": "ES256"})
    code_id_token(logged_in, notified_client)
    configure(metadata={"id_token_signing_alg_values_supported": ["RS256"]})
    with app.app_context():
        keys.delete_key(keys.active_key("ES256"), ["RS256"])

    res = forget(logged_in).follow()
    assert outbound_urls.posted == []
    assert flashes(res, "error") == [
        "Back-channel logout to Test client failed: missing_key: no active signing key for ES256."
    ]


def test_unexpected_delivery_error_is_shown(logged_in, notified_client, monkeypatch):
    def post_form(*args, **kwargs):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(backchannel, "post_form", post_form)
    code_id_token(logged_in, notified_client)
    res = forget(logged_in).follow()
    assert flashes(res, "error") == [
        "Back-channel logout to Test client failed: unexpected."
    ]


def test_no_delivery_without_the_setting(
    logged_in, notified_client, outbound_urls, configure
):
    configure(settings={"backchannel_logout_enabled": False})
    code_id_token(logged_in, notified_client)
    forget(logged_in)
    assert outbound_urls.posted == []


def test_no_delivery_without_openid(logged_in, notified_client, outbound_urls):
    authorize(logged_in, oidc_url(notified_client, scope="profile"))
    forget(logged_in)
    assert outbound_urls.posted == []


def test_no_delivery_after_a_denied_consent(logged_in, notified_client, outbound_urls):
    consent(logged_in, oidc_url(notified_client), accept=False)
    forget(logged_in)
    assert outbound_urls.posted == []


def test_deleted_client_is_skipped(app, logged_in, notified_client, outbound_urls):
    code_id_token(logged_in, notified_client)
    with app.app_context():
        delete_client(
            db.session.scalars(
                select(Client).filter_by(client_id=notified_client["client_id"])
            ).one()
        )

    res = forget(logged_in).follow()
    assert outbound_urls.posted == []
    assert flashes(res, "error") == []


def test_each_client_once(logged_in, notified_client, outbound_urls):
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(200)
    code_id_token(logged_in, notified_client)
    code_id_token(logged_in, notified_client)
    forget(logged_in)
    assert len(outbound_urls.posted) == 1


def test_error_status_is_shown(logged_in, notified_client, outbound_urls):
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(400)
    code_id_token(logged_in, notified_client)
    res = forget(logged_in).follow()
    assert flashes(res, "error") == [
        "Back-channel logout to Test client failed: HTTP 400."
    ]


def test_timeout_is_shown(logged_in, notified_client, monkeypatch):
    def handle(request):
        raise httpx2.ReadTimeout("timed out")

    code_id_token(logged_in, notified_client)
    monkeypatch.setattr(
        outbound, "make_transport", lambda allow: httpx2.MockTransport(handle)
    )
    res = forget(logged_in).follow()
    assert flashes(res, "error") == [
        "Back-channel logout to Test client failed: timed out."
    ]


def test_private_address_is_shown(logged_in, notified_client, configure, monkeypatch):
    configure(settings={"outbound_private_addresses": False})
    code_id_token(logged_in, notified_client)
    monkeypatch.setattr(outbound, "make_transport", REAL_MAKE_TRANSPORT)
    monkeypatch.setattr(
        outbound.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ],
    )
    res = forget(logged_in).follow()
    assert flashes(res, "error") == [
        "Back-channel logout to Test client failed: address 127.0.0.1 is not public."
    ]


def test_invalid_host_name_does_not_stop_the_other_clients(
    app, logged_in, notified_client, outbound_urls, monkeypatch
):
    outbound_urls.responses[BACKCHANNEL_URI] = httpx2.Response(200)
    mock_transport = outbound.make_transport

    def make_transport(allow_private_addresses):
        transport = mock_transport(allow_private_addresses)
        handle = transport.handler

        def handler(request):
            # The real transports raise this error when they encode the host.
            if "a" * 64 in request.url.host:
                raise UnicodeEncodeError("idna", "", 0, 1, "label too long")

            return handle(request)

        return httpx2.MockTransport(handler)

    monkeypatch.setattr(outbound, "make_transport", make_transport)
    other = make_client(
        app,
        client_id="long-host",
        client_secret="secret",
        metadata={
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "scope": "openid profile",
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )
    update_metadata(
        app,
        other,
        {
            "backchannel_logout_uri": "https://" + "a" * 64 + ".example/x",
            "backchannel_logout_session_required": True,
        },
    )
    code_id_token(logged_in, other)
    code_id_token(logged_in, notified_client)
    res = forget(logged_in).follow()
    assert [url for url, _ in outbound_urls.posted] == [BACKCHANNEL_URI]
    assert len(flashes(res, "error")) == 1
    assert len(flashes(res, "success")) == 1


def test_deleted_persona_sends_nothing(
    app, logged_in, notified_client, outbound_urls, persona
):
    code_id_token(logged_in, notified_client)
    # A page load would forget the deleted persona before the logout.
    token = csrf_token(logged_in)
    with app.app_context():
        db.session.delete(db.session.get(Persona, persona["id"]))
        db.session.commit()

    logged_in.post("/interaction/forget", {"csrf_token": token})
    assert outbound_urls.posted == []
    data = session_of(app, logged_in)
    assert SESSION_SID not in data
    assert "_flashes" not in data


def test_session_ends_before_the_delivery(app, persona, monkeypatch):
    def fail(*args):
        raise RuntimeError("delivery failed")

    monkeypatch.setattr(backchannel, "notify", fail)
    with app.test_request_context():
        session[SESSION_PERSONA] = persona["id"]
        session[SESSION_SID] = "sid"
        session[SESSION_LOGOUT_CLIENTS] = ["client"]
        with pytest.raises(RuntimeError):
            end_browser_session()

        assert SESSION_PERSONA not in session
        assert SESSION_SID not in session
        assert SESSION_LOGOUT_CLIENTS not in session
