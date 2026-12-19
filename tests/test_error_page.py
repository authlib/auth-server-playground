from tests.utils import REDIRECT_URI
from tests.utils import callback_params
from tests.utils import error_page_code
from tests.utils import log_in_on_the_way
from tests.utils import oidc_url


def assert_error_page(res, error):
    assert res.content_type == "text/html"
    assert res.headers["Cache-Control"] == "no-store"
    assert "Location" not in res.headers
    assert error_page_code(res) == error
    assert res.html.select_one("#error-description").text


def test_unknown_client(logged_in):
    res = logged_in.get(oidc_url({"client_id": "unknown"}), status=400)
    assert_error_page(res, "invalid_client")


def test_unregistered_redirect_uri(logged_in, client):
    url = oidc_url(client, redirect_uri="https://attacker.test/callback")
    res = logged_in.get(url, status=400)
    assert_error_page(res, "invalid_request")


def test_page_follows_the_browser_language(logged_in):
    url = oidc_url({"client_id": "unknown"})
    res = logged_in.get(url, headers={"Accept-Language": "fr"}, status=400)
    assert '<html lang="fr"' in res.text
    assert res.html.select_one("h2").text == "La requête a échoué"
    assert error_page_code(res) == "invalid_client"


def test_redirectable_error_goes_to_the_client(logged_in, client):
    res = logged_in.get(oidc_url(client, response_type="unknown"))
    assert res.location.startswith(REDIRECT_URI)
    assert callback_params(res)["error"] == "unsupported_response_type"


def test_anonymous_error_goes_to_the_client_after_the_login(testapp, client, persona):
    """Per RFC 9700 §4.11.2, the error is redirected once the user is known."""
    res = testapp.get(oidc_url(client, response_type=None), status=302)
    res = log_in_on_the_way(res, persona)
    assert callback_params(res)["error"] == "invalid_request"


def test_end_session_error(logged_in):
    res = logged_in.get("/oauth/end-session", {"id_token_hint": "x"}, status=400)
    assert_error_page(res, "invalid_request")


def test_client_deleted_before_the_consent(logged_in, client):
    form = logged_in.get(oidc_url(client)).forms["consent"]
    logged_in.get("/admin/en/clients/confidential-client").forms["delete"].submit()
    res = form.submit("accept", status=400)
    assert_error_page(res, "invalid_client")


def test_token_endpoint_errors_stay_in_json(testapp):
    res = testapp.post("/oauth/token", {"grant_type": "unknown"}, status=400)
    assert res.json["error"] == "unsupported_grant_type"
