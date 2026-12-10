from tests.utils import REDIRECT_URI
from tests.utils import callback_params
from tests.utils import consent
from tests.utils import implicit_url
from tests.utils import oidc_url


def test_code_response_has_the_issuer(logged_in, client):
    params = callback_params(consent(logged_in, oidc_url(client)))
    assert "code" in params
    assert params["iss"] == "http://localhost"


def test_error_response_has_the_issuer(logged_in, client):
    params = callback_params(consent(logged_in, oidc_url(client), accept=False))
    assert params["error"] == "access_denied"
    assert params["iss"] == "http://localhost"


def test_implicit_response_has_the_issuer(logged_in, implicit_client):
    res = consent(logged_in, implicit_url(implicit_client))
    assert callback_params(res, fragment=True)["iss"] == "http://localhost"


def test_form_post_response_has_the_issuer(logged_in, client):
    res = consent(logged_in, oidc_url(client, response_mode="form_post"))
    assert res.html.select_one('form input[name="iss"]')["value"] == "http://localhost"
    assert res.html.select_one("form")["action"] == REDIRECT_URI


def test_configured_issuer(logged_in, client, configure):
    configure(metadata={"issuer": "https://issuer.test"})
    params = callback_params(consent(logged_in, oidc_url(client)))
    assert params["iss"] == "https://issuer.test"


def test_issuer_parameter_disabled(logged_in, client, configure):
    configure(metadata={"authorization_response_iss_parameter_supported": False})
    params = callback_params(consent(logged_in, oidc_url(client)))
    assert "code" in params
    assert "iss" not in params
