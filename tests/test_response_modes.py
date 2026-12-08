from tests.test_authorization_code import code_url
from tests.utils import REDIRECT_URI
from tests.utils import authorize_url
from tests.utils import callback_params
from tests.utils import consent


def form_post_params(res):
    """Return the action and the fields of a form_post page."""
    assert res.status_code == 200
    assert res.headers["Cache-Control"] == "no-store"
    form = res.html.select_one("form")
    fields = {field["name"]: field["value"] for field in form.select("input")}
    return form["action"], fields


def test_response_modes_are_published(testapp):
    metadata = testapp.get("/.well-known/oauth-authorization-server").json
    assert metadata["response_modes_supported"] == ["query", "fragment", "form_post"]


def test_code_in_the_fragment(logged_in, client):
    res = consent(logged_in, code_url(client, response_mode="fragment"))
    assert "code" in callback_params(res, fragment=True)


def test_code_with_form_post(logged_in, client):
    res = consent(logged_in, code_url(client, response_mode="form_post"))
    action, fields = form_post_params(res)
    assert action == REDIRECT_URI
    assert fields["state"] == "xyz"
    assert "code" in fields


def test_form_post_escapes_the_values(logged_in, client):
    res = consent(
        logged_in, code_url(client, response_mode="form_post", state='"><script>')
    )
    assert '"><script>' not in res.text
    assert form_post_params(res)[1]["state"] == '"><script>'


def test_denied_consent_with_form_post(logged_in, client):
    res = consent(logged_in, code_url(client, response_mode="form_post"), accept=False)
    assert form_post_params(res)[1]["error"] == "access_denied"


def test_response_mode_that_the_server_does_not_list(logged_in, client, configure):
    configure(metadata={"response_modes_supported": ["query", "fragment"]})
    res = logged_in.get(code_url(client, response_mode="form_post"))
    assert callback_params(res)["error"] == "invalid_request"


def test_unknown_response_mode(logged_in, client):
    res = logged_in.get(code_url(client, response_mode="jwt"))
    assert callback_params(res)["error"] == "invalid_request"


def test_token_in_the_query_is_refused(logged_in, public_client, legacy_grants):
    res = logged_in.get(
        authorize_url(
            response_type="token",
            client_id=public_client["client_id"],
            redirect_uri=REDIRECT_URI,
            scope="profile",
            response_mode="query",
        )
    )
    assert callback_params(res, fragment=True)["error"] == "invalid_request"
