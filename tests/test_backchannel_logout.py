import pytest

from auth_server_playground.interaction import SESSION_LOGOUT_CLIENTS
from auth_server_playground.interaction import SESSION_SID
from auth_server_playground.models import Client
from auth_server_playground.models import db
from tests.utils import callback_params
from tests.utils import consent
from tests.utils import decode_id_token
from tests.utils import exchange_code
from tests.utils import implicit_url
from tests.utils import oidc_url
from tests.utils import select_persona
from tests.utils import session_of

BACKCHANNEL_URI = "http://client.test/backchannel"


def authorize(testapp, url):
    """Open the authorization URL, and consent if the server asks."""
    res = testapp.get(url)
    if "consent" in res.forms:
        res = res.forms["consent"].submit("accept")

    return res


def code_id_token(testapp, client):
    """Run the code flow, and return the ID token claims."""
    code = callback_params(authorize(testapp, oidc_url(client)))["code"]
    id_token = exchange_code(testapp, client, code).json["id_token"]
    return decode_id_token(testapp, id_token).claims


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
    logged_in.get("/interaction/forget")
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


def add_backchannel_uri(app, client):
    """Give the client a backchannel_logout_uri, and return it."""
    with app.app_context():
        stored = Client.query.filter_by(client_id=client["client_id"]).one()
        stored.set_client_metadata(
            {**stored.client_metadata, "backchannel_logout_uri": BACKCHANNEL_URI}
        )
        db.session.commit()

    return client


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
    logged_in.get("/interaction/forget")
    session = session_of(app, logged_in)
    assert SESSION_SID not in session
    assert SESSION_LOGOUT_CLIENTS not in session


def test_session_without_sid_gets_one(app, logged_in, client, persona):
    data = session_of(app, logged_in)
    del data[SESSION_SID]
    serializer = app.session_interface.get_signing_serializer(app)
    (cookie,) = (
        cookie
        for cookie in logged_in.cookiejar
        if cookie.name == app.config["SESSION_COOKIE_NAME"]
    )
    cookie.value = serializer.dumps(data)
    assert SESSION_SID not in session_of(app, logged_in)

    select_persona(logged_in, persona)
    assert code_id_token(logged_in, client)["sid"]
