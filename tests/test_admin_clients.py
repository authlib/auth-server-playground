import json

import httpx2
import pytest
from joserfc.jwk import RSAKey
from sqlalchemy import func
from sqlalchemy import select

from auth_server_playground.models import Client
from auth_server_playground.models import ClientAssertion
from auth_server_playground.models import Token
from auth_server_playground.models import db
from auth_server_playground.settings import MAX_LIFETIME
from auth_server_playground.store import delete_dynamic_clients
from tests.conftest import make_client
from tests.utils import client_credentials_token
from tests.utils import csrf_token
from tests.utils import htmx_post
from tests.utils import section_of
from tests.utils import submit_with

JWKS_URI = "https://client.test/jwks.json"


def text(res, selector):
    return res.html.select_one(selector).get_text(" ", strip=True)


def new_client_form(testapp, **values):
    """Return the new client form. The name of a list sets its first row."""
    form = testapp.get("/admin/en/clients/new").forms["client"]
    form["client_name"] = "Demo"
    form["redirect_uris-0"] = "https://client.test/callback"
    form["grant_types"] = ["authorization_code", "refresh_token", "client_credentials"]
    form["response_types"] = ["code"]
    form["token_endpoint_auth_method"] = "client_secret_basic"
    for key, value in values.items():
        form[f"{key}-0" if f"{key}-0" in form.fields else key] = value

    return form


def submit_new_client(testapp, **values):
    """Fill and submit the new client form."""
    return submit_with(new_client_form(testapp, **values), picks={"scope": ["profile"]})


def stored(app, client_id):
    with app.app_context():
        client = db.session.scalars(select(Client).filter_by(client_id=client_id)).one()
        return {
            "client_id": client.client_id,
            "client_secret": client.client_secret,
            "client_metadata": client.client_metadata,
        }


def test_create_client_with_a_chosen_id(app, testapp):
    res = submit_new_client(testapp, client_id="my-client")
    assert res.location.endswith("/admin/en/clients/my-client")
    client = stored(app, "my-client")
    assert client["client_secret"]
    assert client["client_metadata"]["client_name"] == "Demo"
    assert client["client_metadata"]["redirect_uris"] == [
        "https://client.test/callback"
    ]
    assert client_credentials_token(testapp, client).json["access_token"]


def test_create_client_with_a_random_id(app, testapp):
    res = submit_new_client(testapp).follow()
    with app.app_context():
        client = db.session.scalars(select(Client)).one()

    assert client.client_id
    assert client.client_id in res


def test_public_client_has_no_secret(app, testapp):
    submit_new_client(testapp, client_id="public", token_endpoint_auth_method="none")
    assert stored(app, "public")["client_secret"] == ""


def test_duplicate_client_id_is_refused(testapp, client):
    res = submit_new_client(testapp, client_id=client["client_id"])
    assert res.status_int == 200
    assert "already" in text(res, "#wrap-client_id")


def test_redirect_uris_must_be_urls(testapp):
    res = submit_new_client(testapp, redirect_uris="not a url")
    assert res.status_int == 200
    assert "http or https" in text(res, "#redirect_uris-0-error")


def test_edit_client(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["client_name"] = "Renamed"
    submit_with(form, rows={"contacts": ["dev@client.test", "ops@client.test"]})
    metadata = stored(app, client["client_id"])["client_metadata"]
    assert metadata["client_name"] == "Renamed"
    assert metadata["contacts"] == ["dev@client.test", "ops@client.test"]


def test_save_the_client_scopes(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    submit_with(form, picks={"scope": ["openid", "email"]}).follow()
    metadata = stored(app, client["client_id"])["client_metadata"]
    assert metadata["scope"] == "openid email"


def test_unsupported_scope_is_marked(testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    submit_with(form, picks={"scope": ["profile", "custom:read"]}).follow()
    res = testapp.get(f"/admin/en/clients/{client['client_id']}")
    chip = res.html.select_one('#scope-value [data-value="custom:read"]')
    label = chip.select_one("[data-combobox-chip-label]")
    assert label.get_text(" ", strip=True) == "custom:read not supported by the server"
    assert label.select_one("mark").text == "not supported by the server"
    assert not res.html.select_one('#scope-value [data-value="profile"] mark')


@pytest.mark.parametrize(
    ("lang", "name"), [("en", "Remove custom:read"), ("fr", "Retirer custom:read")]
)
def test_scope_chip_remove_button_name(testapp, client, lang, name):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    submit_with(form, picks={"scope": ["profile", "custom:read"]}).follow()
    res = testapp.get(f"/admin/{lang}/clients/{client['client_id']}")
    chip = res.html.select_one('#scope-value [data-value="custom:read"]')
    assert chip.select_one("[data-combobox-remove]")["aria-label"] == name


def test_untouched_save_keeps_the_client_scopes(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    submit_with(form).follow()
    metadata = stored(app, client["client_id"])["client_metadata"]
    assert metadata["scope"] == "openid profile"


def test_remove_every_client_scope(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    submit_with(form, picks={"scope": []}).follow()
    assert "scope" not in stored(app, client["client_id"])["client_metadata"]


def test_scope_text_not_picked(app, testapp):
    form = new_client_form(testapp, client_id="typed")
    form["scope-query"] = "openid"
    res = submit_with(form)
    assert res.status_int == 200
    assert text(res, "#scope-error") == "Choose a suggestion or clear the text."
    with app.app_context():
        assert not db.session.scalars(
            select(Client).filter_by(client_id="typed")
        ).first()


def test_picked_scopes_with_an_empty_text(app, testapp):
    form = new_client_form(testapp, client_id="picked")
    res = submit_with(form, picks={"scope": ["openid", "profile"]})
    assert res.status_int == 302
    assert stored(app, "picked")["client_metadata"]["scope"] == "openid profile"


@pytest.mark.parametrize("scope", ["openid profile", 'a"b', "a\\b"])
def test_invalid_scope_syntax(app, testapp, scope):
    form = new_client_form(testapp, client_id="bad-scope")
    res = submit_with(form, picks={"scope": ["profile", scope]})
    assert res.status_int == 200
    assert text(res, "#scope-error") == (
        f'Invalid scopes: {scope}. A scope has no space, no " and no \\.'
    )
    with app.app_context():
        assert not db.session.scalars(
            select(Client).filter_by(client_id="bad-scope")
        ).first()


def test_invalid_scope_is_escaped(app, testapp):
    form = new_client_form(testapp, client_id="bad-scope")
    res = submit_with(form, picks={"scope": ["<svg onload=alert(1)>"]})
    assert res.status_int == 200
    assert text(res, "#scope-error").startswith(
        "Invalid scopes: <svg onload=alert(1)>."
    )
    assert "&lt;svg" in res.text
    assert "<svg" not in res.text


def suggestion_values(res):
    return [button["data-value"] for button in res.html.select("button")]


def test_scope_suggestions_follow_the_case(testapp, configure):
    configure(metadata={"scopes_supported": ["read"]})
    form = testapp.get("/admin/en/clients/new").forms["client"]
    form["scope-query"] = "Read"
    res = htmx_post(form, "scope-suggestions")
    assert suggestion_values(res) == ["read", "Read"]
    assert text(res, '[data-value="Read"]') == 'Add "Read"'


def test_scope_suggestions_put_the_exact_match_first(testapp, configure):
    configure(metadata={"scopes_supported": ["admin:read", "read:all", "read"]})
    form = testapp.get("/admin/en/clients/new").forms["client"]
    form["scope-query"] = "read"
    res = htmx_post(form, "scope-suggestions")
    assert suggestion_values(res) == ["read", "read:all", "admin:read"]


def test_stored_scopes_skip_the_syntax_check(app, testapp):
    make_client(
        app,
        client_id="legacy-scopes",
        client_secret="legacy-secret",
        metadata={"scope": "openid lecture:é"},
    )
    form = testapp.get("/admin/en/clients/legacy-scopes").forms["client"]
    form["client_name"] = "Renamed"
    assert submit_with(form).status_int == 302
    metadata = stored(app, "legacy-scopes")["client_metadata"]
    assert metadata["client_name"] == "Renamed"
    assert metadata["scope"] == "openid lecture:é"

    form = testapp.get("/admin/en/clients/legacy-scopes").forms["client"]
    res = submit_with(form, picks={"scope": ["openid", "lecture:é", 'a"b']})
    assert text(res, "#scope-error") == (
        'Invalid scopes: a"b. A scope has no space, no " and no \\.'
    )


def test_server_scopes_skip_the_client_syntax_check(app, testapp, configure):
    configure(metadata={"scopes_supported": ["openid", "lecture:é"]})
    form = new_client_form(testapp, client_id="server-scopes")
    assert submit_with(form, picks={"scope": ["openid", "lecture:é"]}).status_int == 302
    assert (
        stored(app, "server-scopes")["client_metadata"]["scope"] == "openid lecture:é"
    )

    form = new_client_form(testapp, client_id="forged-scopes")
    res = submit_with(form, picks={"scope": ["lecture:é", 'a"b']})
    assert text(res, "#scope-error") == (
        'Invalid scopes: a"b. A scope has no space, no " and no \\.'
    )
    with app.app_context():
        assert not db.session.scalars(
            select(Client).filter_by(client_id="forged-scopes")
        ).first()


def test_redirect_uri_with_spaces_is_stripped(app, testapp):
    form = new_client_form(
        testapp, client_id="spaced", redirect_uris=" https://app.example/cb "
    )
    assert submit_with(form).status_int == 302
    metadata = stored(app, "spaced")["client_metadata"]
    assert metadata["redirect_uris"] == ["https://app.example/cb"]


def test_scope_suggestions_come_from_the_server(testapp, client, configure):
    configure(metadata={"scopes_supported": ["openid", "custom:read"]})
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["scope-query"] = "cus"
    res = htmx_post(form, "scope-suggestions")
    assert [b.text.strip() for b in res.html.select("button")][:1] == ["custom:read"]


def test_edit_client_keeps_its_secret(app, testapp, client):
    testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"].submit()
    assert stored(app, client["client_id"])["client_secret"] == client["client_secret"]


def test_switch_to_a_confidential_method_creates_a_secret(app, testapp, public_client):
    form = testapp.get(f"/admin/en/clients/{public_client['client_id']}").forms[
        "client"
    ]
    form["token_endpoint_auth_method"] = "client_secret_post"
    form.submit()
    assert stored(app, public_client["client_id"])["client_secret"]


def test_switch_to_a_public_client_drops_the_secret(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["token_endpoint_auth_method"] = "none"
    form.submit()
    assert stored(app, client["client_id"])["client_secret"] == ""


def test_regenerate_secret(app, testapp, client):
    page = testapp.get(f"/admin/en/clients/{client['client_id']}")
    page.forms["regenerate"].submit()
    assert stored(app, client["client_id"])["client_secret"] != client["client_secret"]
    client_credentials_token(testapp, client, status=401)


def test_public_client_has_no_regenerate_button(testapp, public_client):
    page = testapp.get(f"/admin/en/clients/{public_client['client_id']}")
    assert "regenerate" not in page.forms


def test_delete_client_with_its_tokens(app, testapp, client):
    client_credentials_token(testapp, client)
    page = testapp.get(f"/admin/en/clients/{client['client_id']}")
    res = page.forms["delete"].submit()
    assert res.location.endswith("/admin/en/clients")
    with app.app_context():
        assert (
            db.session.scalar(
                select(func.count())
                .select_from(Client)
                .filter_by(client_id=client["client_id"])
            )
            == 0
        )
        assert (
            db.session.scalar(
                select(func.count())
                .select_from(Token)
                .filter_by(client_id=client["client_id"])
            )
            == 0
        )


def test_unsupported_values_are_marked(testapp, client):
    res = testapp.get(f"/admin/en/clients/{client['client_id']}")
    assert "not supported" in text(res, 'label[for="grant_types-2"]')  # password
    assert "not supported" not in text(res, 'label[for="grant_types-0"]')
    password = res.html.select_one("#grant_types-2")
    assert password.has_attr("checked")
    assert not password.has_attr("disabled")


def test_clients_list(testapp, client, public_client):
    res = testapp.get("/admin/en/clients")
    rows = text(res, "table")
    assert client["client_id"] in rows
    assert public_client["client_id"] in rows
    assert "password" in text(res, '[data-type="warning"]')


def test_unknown_client(testapp):
    testapp.get("/admin/en/clients/unknown", status=404)


def test_regenerate_without_a_secret(app, testapp, public_client):
    page = testapp.get(f"/admin/en/clients/{public_client['client_id']}")
    form = page.forms["delete"]
    res = testapp.post(
        f"/admin/en/clients/{public_client['client_id']}/secret",
        {"regenerate-csrf_token": form["delete-csrf_token"].value},
    )
    assert "This client has no secret." in text(res.follow(), '[data-type="error"]')
    assert stored(app, public_client["client_id"])["client_secret"] == ""


def test_home_without_warning_for_a_supported_client(testapp):
    submit_new_client(testapp, client_id="fine")
    res = testapp.get("/admin/en/")
    assert not res.html.select('[data-type="warning"]')


@pytest.mark.parametrize("value", ["a/b", "new", "..", "x" * 49, "with space"])
def test_invalid_client_id(app, testapp, value):
    res = submit_new_client(testapp, client_id=value)
    assert res.status_int == 200
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(Client)) == 0


def test_client_id_is_stripped(app, testapp):
    submit_new_client(testapp, client_id="  spaced  ")
    assert stored(app, "spaced")


@pytest.mark.parametrize(
    "value",
    [
        "https://",
        "https://client.test/cb#frag",
        "ftp://client.test/cb",
        "http://[::1/cb",
    ],
)
def test_invalid_redirect_uri(testapp, value):
    res = submit_new_client(testapp, redirect_uris=value)
    assert res.status_int == 200
    assert "http or https" in text(res, "#redirect_uris-0-error")
    assert res.html.select_one("#redirect_uris-0")["value"] == value


def test_invalid_logo_uri(testapp):
    res = submit_new_client(testapp, logo_uri="javascript:alert(1)")
    assert res.status_int == 200
    assert text(res, "#logo_uri-error")


def set_metadata(app, client_id, **metadata):
    with app.app_context():
        client = db.session.scalars(select(Client).filter_by(client_id=client_id)).one()
        client.set_client_metadata({**client.client_metadata, **metadata})
        db.session.commit()


def test_edit_keeps_the_metadata_without_field(app, testapp, client):
    set_metadata(app, client["client_id"], jwks_uri="https://client.test/jwks")
    testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"].submit()
    metadata = stored(app, client["client_id"])["client_metadata"]
    assert metadata["jwks_uri"] == "https://client.test/jwks"


def test_edit_removes_a_cleared_field(app, testapp, client):
    set_metadata(app, client["client_id"], logo_uri="https://client.test/logo.png")
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["logo_uri"] = ""
    form.submit()
    assert "logo_uri" not in stored(app, client["client_id"])["client_metadata"]


def test_edit_keeps_unknown_values(app, testapp, client):
    set_metadata(
        app,
        client["client_id"],
        token_endpoint_auth_method="tls_client_auth",
        grant_types=[
            "authorization_code",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
        ],
    )
    res = testapp.get(f"/admin/en/clients/{client['client_id']}")
    assert "not supported" in text(res, "#wrap-token_endpoint_auth_method")
    res.forms["client"].submit()
    metadata = stored(app, client["client_id"])["client_metadata"]
    assert metadata["token_endpoint_auth_method"] == "tls_client_auth"
    assert "urn:ietf:params:oauth:grant-type:jwt-bearer" in metadata["grant_types"]


def test_client_page_has_unique_ids(testapp, client):
    res = testapp.get(f"/admin/en/clients/{client['client_id']}")
    ids = [element["id"] for element in res.html.select("[id]")]
    assert len(ids) == len(set(ids))


def test_navigation_marks_the_clients_section(testapp, client):
    res = testapp.get(f"/admin/en/clients/{client['client_id']}")
    assert text(res, 'nav [aria-current="true"]') == "Clients"
    assert not res.html.select('nav [aria-current="page"]')


def test_client_openid_fields(app, testapp, configure):
    configure(metadata={"id_token_signing_alg_values_supported": ["RS256", "ES256"]})
    form = testapp.get("/admin/en/clients/new").forms["client"]
    form["client_id"] = "oidc-client"
    form["redirect_uris-0"] = "https://client.test/cb"
    form["id_token_signed_response_alg"] = "ES256"
    form["default_max_age"] = "600"
    form.submit().follow()
    with app.app_context():
        metadata = (
            db.session.scalars(select(Client).filter_by(client_id="oidc-client"))
            .one()
            .client_metadata
        )
        assert metadata["id_token_signed_response_alg"] == "ES256"
        assert metadata["default_max_age"] == 600


def test_client_userinfo_algorithm(app, testapp, configure):
    configure(metadata={"userinfo_signing_alg_values_supported": ["RS256", "ES256"]})
    form = testapp.get("/admin/en/clients/new").forms["client"]
    assert [option[0] for option in form["userinfo_signed_response_alg"].options] == [
        "",
        "RS256",
        "ES256",
    ]
    assert "Unsigned JSON" in testapp.get("/admin/en/clients/new")
    form["client_id"] = "signed-client"
    form["redirect_uris-0"] = "https://client.test/cb"
    form["userinfo_signed_response_alg"] = "ES256"
    form.submit().follow()
    with app.app_context():
        metadata = (
            db.session.scalars(select(Client).filter_by(client_id="signed-client"))
            .one()
            .client_metadata
        )
        assert metadata["userinfo_signed_response_alg"] == "ES256"


def test_unpublished_userinfo_algorithm_is_marked(app, testapp, configure):
    make_client(
        app,
        client_id="signed-client",
        client_secret="signed-secret",
        metadata={"userinfo_signed_response_alg": "ES256"},
    )
    res = testapp.get("/admin/en/clients/signed-client")
    assert "ES256 (not supported by the server)" in res
    assert "userinfo_signed_response_alg" in testapp.get("/admin/en/clients")


def test_unsupported_stored_value_is_escaped(app, testapp):
    make_client(
        app,
        client_id="signed-client",
        client_secret="signed-secret",
        metadata={"userinfo_signed_response_alg": "<b>ES256</b>"},
    )
    res = testapp.get("/admin/en/clients/signed-client")
    option = res.html.select_one(
        '#userinfo_signed_response_alg option[value="<b>ES256</b>"]'
    )
    assert option.text == "<b>ES256</b> (not supported by the server)"
    assert "&lt;b&gt;ES256&lt;/b&gt; (not supported" in res.text


def test_client_openid_fields_are_optional(app, testapp):
    form = testapp.get("/admin/en/clients/new").forms["client"]
    form["client_id"] = "plain-client"
    form.submit().follow()
    with app.app_context():
        metadata = (
            db.session.scalars(select(Client).filter_by(client_id="plain-client"))
            .one()
            .client_metadata
        )
        assert "id_token_signed_response_alg" not in metadata
        assert "default_max_age" not in metadata


def test_no_openid_fields_without_openid(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    form = testapp.get("/admin/en/clients/new").forms["client"]
    assert "id_token_signed_response_alg" not in form.fields
    assert "userinfo_signed_response_alg" not in form.fields


def test_openid_values_are_kept_without_openid(app, testapp, configure, client):
    with app.app_context():
        stored = db.session.scalars(
            select(Client).filter_by(client_id="confidential-client")
        ).one()
        stored.set_client_metadata(
            {
                **stored.client_metadata,
                "default_max_age": 60,
                "id_token_signed_response_alg": "ES256",
            }
        )
        db.session.commit()

    configure(metadata={"scopes_supported": ["profile"]})
    testapp.get("/admin/en/clients/confidential-client").forms["client"].submit()
    with app.app_context():
        stored = db.session.scalars(
            select(Client).filter_by(client_id="confidential-client")
        ).one()
        assert stored.client_metadata["default_max_age"] == 60
        assert stored.client_metadata["id_token_signed_response_alg"] == "ES256"


def test_disabled_algorithm_is_marked(app, testapp, configure):
    configure(metadata={"id_token_signing_alg_values_supported": ["RS256", "ES256"]})
    make_client(
        app,
        client_id="es-client",
        client_secret="es-secret",
        metadata={"id_token_signed_response_alg": "ES256"},
    )
    configure(metadata={"id_token_signing_alg_values_supported": ["RS256"]})
    res = testapp.get("/admin/en/clients/es-client")
    assert "ES256 (not supported by the server)" in res
    assert "id_token_signed_response_alg" in testapp.get("/admin/en/clients")
    res.forms["client"].submit().follow()
    assert (
        stored(app, "es-client")["client_metadata"]["id_token_signed_response_alg"]
        == "ES256"
    )


def test_delete_client_deletes_its_assertions(app, testapp, client):
    with app.app_context():
        db.session.add(
            ClientAssertion(client_id=client["client_id"], jti="j", expires_at=0)
        )
        db.session.commit()

    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["delete"]
    form.submit()
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(ClientAssertion)) == 0


def test_delete_dynamic_clients(app, client, dynamic_client):
    """A static client in the list stays."""
    with app.app_context():
        assert delete_dynamic_clients([client["client_id"], "dynamic-client"]) == 1
        assert [c.client_id for c in db.session.scalars(select(Client))] == [
            client["client_id"]
        ]


def test_is_dynamic(app, client, dynamic_client):
    with app.app_context():
        assert (
            db.session.scalars(select(Client).filter_by(client_id="dynamic-client"))
            .one()
            .is_dynamic
        )
        assert (
            not db.session.scalars(
                select(Client).filter_by(client_id=client["client_id"])
            )
            .one()
            .is_dynamic
        )


def test_private_key_jwt_client_has_no_secret(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["token_endpoint_auth_method"] = "private_key_jwt"
    form["jwks_uri"] = JWKS_URI
    form.submit()
    with app.app_context():
        assert (
            db.session.scalars(select(Client).filter_by(client_id=client["client_id"]))
            .one()
            .client_secret
            == ""
        )


def public_jwks(rsa_pool):
    return {"keys": [RSAKey.import_key(rsa_pool[0]).as_dict(private=False)]}


def metadata_of(app, client_id):
    with app.app_context():
        return (
            db.session.scalars(select(Client).filter_by(client_id=client_id))
            .one()
            .client_metadata
        )


def test_private_key_jwt_client_with_jwks_uri(app, testapp):
    res = submit_new_client(
        testapp,
        client_id="pkjwt",
        token_endpoint_auth_method="private_key_jwt",
        jwks_uri=JWKS_URI,
    )
    assert res.status_int == 302
    assert metadata_of(app, "pkjwt")["jwks_uri"] == JWKS_URI


def test_private_key_jwt_client_with_jwks(app, testapp, rsa_pool):
    jwks = public_jwks(rsa_pool)
    submit_new_client(
        testapp,
        client_id="pkjwt",
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps(jwks),
    )
    assert metadata_of(app, "pkjwt")["jwks"] == jwks


def test_private_key_jwt_needs_keys(testapp):
    res = submit_new_client(testapp, token_endpoint_auth_method="private_key_jwt")
    assert res.html.select_one("#jwks-error")


@pytest.mark.parametrize(
    "values",
    [
        {"jwks": "{not json"},
        {
            "jwks": json.dumps(
                {
                    "keys": [
                        {
                            "kty": "oct",
                            "k": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
                        }
                    ]
                }
            )
        },
        {"jwks": json.dumps({"keys": []}), "jwks_uri": JWKS_URI},
        {"jwks": json.dumps({"keys": "x"})},
        {"jwks": json.dumps([])},
    ],
)
def test_invalid_jwks(testapp, values):
    res = submit_new_client(testapp, **values)
    assert res.html.select_one("#jwks-error")


def test_algorithm_must_fit_the_method(testapp):
    res = submit_new_client(
        testapp,
        token_endpoint_auth_method="client_secret_jwt",
        token_endpoint_auth_signing_alg="RS256",
    )
    assert res.html.select_one("#token_endpoint_auth_signing_alg-error")


def test_request_object_settings(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["request_object_signing_alg"] = "RS256"
    form["require_signed_request_object"] = True
    form.submit()
    metadata = metadata_of(app, client["client_id"])
    assert metadata["request_object_signing_alg"] == "RS256"
    assert metadata["require_signed_request_object"] is True


def test_request_uris(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    submit_with(
        form,
        rows={
            "request_uris": [
                "https://client.test/a.jwt",
                "",
                "https://client.test/b.jwt",
            ]
        },
    )
    assert metadata_of(app, client["client_id"])["request_uris"] == [
        "https://client.test/a.jwt",
        "https://client.test/b.jwt",
    ]
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    assert [form[f"request_uris-{i}"].value for i in range(2)] == [
        "https://client.test/a.jwt",
        "https://client.test/b.jwt",
    ]
    submit_with(form, rows={"request_uris": []})
    assert "request_uris" not in metadata_of(app, client["client_id"])


@pytest.mark.parametrize("insecure_transport", [False])
@pytest.mark.parametrize(
    "value", ["ftp://client.test/a.jwt", "http://client.test/a.jwt"]
)
def test_invalid_request_uris(testapp, value):
    res = submit_new_client(testapp, request_uris=value)
    assert res.html.select_one("#request_uris-error")


def test_stored_request_uris_do_not_block_a_save_without_openid(
    app, testapp, client, configure
):
    with app.app_context():
        stored = db.session.scalars(
            select(Client).filter_by(client_id=client["client_id"])
        ).one()
        stored.set_client_metadata(
            {**stored.client_metadata, "request_uris": ["ftp://client.test/a.jwt"]}
        )
        db.session.commit()

    configure(metadata={"scopes_supported": ["profile"]})
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    # The OpenID Connect rules do not apply: the form hides request_uris.
    form.submit().follow()
    assert metadata_of(app, client["client_id"])["request_uris"] == [
        "ftp://client.test/a.jwt"
    ]


def test_unsigned_request_objects_by_default(app, testapp, client):
    testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"].submit()
    assert "require_signed_request_object" not in metadata_of(app, client["client_id"])


def test_unsupported_algorithm_is_marked(app, testapp, configure):
    configure(
        metadata={
            "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "private_key_jwt",
            ],
            "revocation_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "private_key_jwt",
            ],
        }
    )
    make_client(
        app,
        client_id="ps256-client",
        client_secret="s",
        metadata={"token_endpoint_auth_signing_alg": "PS256"},
    )
    res = testapp.get("/admin/en/clients/ps256-client")
    option = res.html.select_one(
        '#token_endpoint_auth_signing_alg option[value="PS256"]'
    )
    assert "not supported by the server" in option.text


def test_no_request_object_fields_without_openid(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    form = testapp.get("/admin/en/clients/new").forms["client"]
    assert "request_object_signing_alg" not in form.fields


def test_dynamic_client_page(testapp, dynamic_client):
    res = testapp.get("/admin/en/clients/dynamic-client")
    values = {field["value"] for field in res.html.select("input.copy-value")}
    assert "dynamic-registration-token" in values
    assert "http://localhost/oauth/register/dynamic-client" in values


def test_static_client_page_has_no_registration(testapp, client):
    res = testapp.get(f"/admin/en/clients/{client['client_id']}")
    assert "/oauth/register/" not in res.text


def test_clients_list_marks_dynamic_clients(testapp, client, dynamic_client):
    rows = testapp.get("/admin/en/clients").html.select("tbody tr")
    marked = {row.select_one("code").text for row in rows if row.select_one("mark")}
    assert marked == {"dynamic-client"}


def test_delete_the_dynamic_clients(app, testapp, client, dynamic_client):
    page = testapp.get("/admin/en/clients").click(href="/dynamic-clients/delete")
    assert [item.code.text for item in page.html.select("article li")] == [
        "dynamic-client"
    ]
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(Client)) == 2

    res = page.forms["delete-dynamic"].submit().follow()
    assert 'data-type="success"' in res
    with app.app_context():
        assert [c.client_id for c in db.session.scalars(select(Client))] == [
            client["client_id"]
        ]


def test_client_registered_after_the_confirmation_stays(app, testapp, dynamic_client):
    form = testapp.get("/admin/en/dynamic-clients/delete").forms["delete-dynamic"]
    make_client(
        app,
        client_id="late-client",
        client_secret="late-secret",
        registration_access_token="late-registration-token",
        metadata={"grant_types": ["client_credentials"], "response_types": []},
    )
    form.submit()
    with app.app_context():
        assert [c.client_id for c in db.session.scalars(select(Client))] == [
            "late-client"
        ]


def test_delete_without_client_ids_shows_the_confirmation(app, testapp, dynamic_client):
    """A POST without the list of the confirmation page deletes nothing."""
    res = testapp.post(
        "/admin/en/dynamic-clients/delete", {"csrf_token": csrf_token(testapp)}
    )
    assert res.html.select_one("#delete-dynamic")
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(Client)) == 1


def test_confirmation_without_dynamic_clients(testapp, client):
    res = testapp.get("/admin/en/dynamic-clients/delete")
    assert res.location.endswith("/admin/en/clients")


def test_no_delete_button_without_dynamic_clients(testapp, client):
    assert "delete-dynamic" not in testapp.get("/admin/en/clients")


SECTOR_URI = "https://sector.test/uris.json"


def test_client_form_saves_the_subject_type(
    app, testapp, pairwise_server, outbound_urls
):
    outbound_urls.responses[SECTOR_URI] = httpx2.Response(
        200, json=["https://client.test/callback"]
    )
    submit_new_client(
        testapp,
        client_id="pairwise-client",
        subject_type="pairwise",
        sector_identifier_uri=SECTOR_URI,
    ).follow()
    metadata = metadata_of(app, "pairwise-client")
    assert metadata["subject_type"] == "pairwise"
    assert metadata["sector_identifier_uri"] == SECTOR_URI


def test_subject_type_is_optional(app, testapp, pairwise_server):
    submit_new_client(testapp, client_id="public-client").follow()
    metadata = metadata_of(app, "public-client")
    assert "subject_type" not in metadata
    assert "sector_identifier_uri" not in metadata


def test_unpublished_subject_type_is_marked(app, testapp):
    make_client(
        app,
        client_id="pairwise-client",
        client_secret="pairwise-secret",
        metadata={"subject_type": "pairwise"},
    )
    res = testapp.get("/admin/en/clients/pairwise-client")
    assert "pairwise (not supported by the server)" in res
    assert "subject_type" in testapp.get("/admin/en/clients")


def test_sector_document_must_list_the_redirect_uris(
    testapp, pairwise_server, outbound_urls
):
    outbound_urls.responses[SECTOR_URI] = httpx2.Response(
        200, json=["https://other.test/callback"]
    )
    res = submit_new_client(
        testapp, subject_type="pairwise", sector_identifier_uri=SECTOR_URI
    )
    assert "The sector identifier document is refused" in text(
        res, "#sector_identifier_uri-error"
    )


def test_pairwise_client_on_two_hosts_needs_a_sector(testapp, pairwise_server):
    form = new_client_form(testapp, subject_type="pairwise")
    res = submit_with(
        form,
        rows={"redirect_uris": ["https://a.test/cb", "https://b.test/cb"]},
        picks={"scope": ["profile"]},
    )
    assert "needs all its redirect URIs on one host" in text(
        res, "#redirect_uris-error"
    )


def test_client_on_two_hosts_of_a_pairwise_only_server_needs_a_sector(
    testapp, configure
):
    configure(metadata={"subject_types_supported": ["pairwise"]})
    form = new_client_form(testapp)
    res = submit_with(
        form,
        rows={"redirect_uris": ["https://a.test/cb", "https://b.test/cb"]},
        picks={"scope": ["profile"]},
    )
    assert "needs all its redirect URIs on one host" in text(
        res, "#redirect_uris-error"
    )


@pytest.mark.parametrize(
    ("subject_types", "label"),
    [
        (["public", "pairwise"], "Default (public)"),
        (["pairwise"], "Default (pairwise)"),
    ],
)
def test_default_subject_type_label(testapp, configure, subject_types, label):
    configure(metadata={"subject_types_supported": subject_types})
    res = testapp.get("/admin/en/clients/new")
    assert text(res, '#subject_type option[value=""]') == label


@pytest.mark.parametrize("insecure_transport", [False])
def test_jwks_uri_must_be_https(testapp):
    res = submit_new_client(testapp, jwks_uri="http://client.test/jwks.json")
    assert "Use an https URL." in text(res, "#jwks_uri-error")


@pytest.mark.parametrize("insecure_transport", [False])
def test_sector_identifier_uri_must_be_https(testapp, pairwise_server):
    res = submit_new_client(
        testapp, sector_identifier_uri="http://sector.test/uris.json"
    )
    assert "Use an https URL." in text(res, "#sector_identifier_uri-error")


@pytest.mark.parametrize("insecure_transport", [False])
def test_sector_error_shows_when_the_field_is_hidden(testapp):
    res = submit_new_client(
        testapp, sector_identifier_uri="http://sector.test/uris.json"
    )
    assert not wrapper_hidden(res, "sector_identifier_uri")
    assert "Use an https URL." in text(res, "#sector_identifier_uri-error")


def test_client_form_has_no_browser_validation(testapp):
    res = testapp.get("/admin/en/clients/new")
    assert res.html.select_one("form#client").has_attr("novalidate")


def test_stored_sector_identifier_uri_is_not_fetched_without_openid(
    app, testapp, configure, pairwise_server, outbound_urls
):
    make_client(
        app,
        client_id="pairwise-client",
        client_secret="pairwise-secret",
        metadata={"subject_type": "pairwise", "sector_identifier_uri": SECTOR_URI},
    )
    configure(metadata={"scopes_supported": ["profile"]})
    form = testapp.get("/admin/en/clients/pairwise-client").forms["client"]
    form.submit().follow()
    assert outbound_urls.requested == []


def test_hidden_openid_rules_do_not_block_a_save(app, testapp, configure):
    make_client(
        app,
        client_id="pairwise-client",
        client_secret="pairwise-secret",
        metadata={"subject_type": "pairwise", "redirect_uris": ["https://a.test/cb"]},
    )
    configure(metadata={"scopes_supported": ["profile"]})
    form = testapp.get("/admin/en/clients/pairwise-client").forms["client"]
    submit_with(
        form,
        rows={"redirect_uris": ["https://a.test/cb", "https://b.test/cb"]},
        picks={"scope": ["profile"]},
    ).follow()
    uris = metadata_of(app, "pairwise-client")["redirect_uris"]
    assert uris == ["https://a.test/cb", "https://b.test/cb"]


@pytest.fixture
def sector_client(app, pairwise_server, outbound_urls):
    """Return a pairwise client whose sector host is down."""
    make_client(
        app,
        client_id="pairwise-client",
        client_secret="pairwise-secret",
        metadata={
            "subject_type": "pairwise",
            "sector_identifier_uri": SECTOR_URI,
            "redirect_uris": ["https://client.test/callback"],
        },
    )


def test_unchanged_sector_is_not_fetched(app, testapp, sector_client, outbound_urls):
    form = testapp.get("/admin/en/clients/pairwise-client").forms["client"]
    form["client_name"] = "Renamed"
    form.submit().follow()
    assert metadata_of(app, "pairwise-client")["client_name"] == "Renamed"
    assert outbound_urls.requested == []


def test_changed_redirect_uris_fetch_the_sector(testapp, sector_client, outbound_urls):
    form = testapp.get("/admin/en/clients/pairwise-client").forms["client"]
    form["redirect_uris-0"] = "https://client.test/other"
    res = form.submit()
    assert "The sector identifier document is refused" in text(
        res, "#sector_identifier_uri-error"
    )
    assert outbound_urls.requested == [SECTOR_URI]


def test_client_with_a_response_type_without_its_grant(testapp):
    res = submit_new_client(testapp, grant_types=["client_credentials"])
    assert "Each response type needs its grants" in text(res, "#wrap-response_types")


def test_client_with_an_unused_grant(testapp, oidc_flows):
    res = submit_new_client(
        testapp, grant_types=["authorization_code", "implicit"], response_types=["code"]
    )
    assert "each need a response type" in text(res, "#wrap-grant_types")


def test_client_rules_apply_without_openid(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    res = submit_new_client(testapp, grant_types=["client_credentials"])
    assert "Each response type needs its grants" in text(res, "#wrap-response_types")


def test_unsigned_id_token_with_the_implicit_flow(testapp, oidc_flows, configure):
    configure(metadata={"id_token_signing_alg_values_supported": ["RS256", "none"]})
    res = submit_new_client(
        testapp,
        grant_types=["implicit"],
        response_types=["id_token"],
        id_token_signed_response_alg="none",
    )
    assert "none only fits the response types without id_token" in text(
        res, "#wrap-id_token_signed_response_alg"
    )


def test_response_types_choices_follow_the_server(testapp):
    res = testapp.get("/admin/en/clients/new")
    boxes = res.html.select("input[name=response_types]")
    assert [box["value"] for box in boxes] == ["code"]


def test_stored_response_type_in_another_order(app, testapp, oidc_flows):
    make_client(
        app,
        client_id="unordered-client",
        client_secret="s",
        metadata={
            "grant_types": ["implicit"],
            "response_types": ["token id_token"],
        },
    )
    res = testapp.get("/admin/en/clients/unordered-client")
    boxes = res.html.select("input[name=response_types]")
    assert [box["value"] for box in boxes].count("id_token token") == 1
    assert "token id_token" not in [box["value"] for box in boxes]
    checked = [box["value"] for box in boxes if box.has_attr("checked")]
    assert checked == ["id_token token"]

    res.forms["client"].submit()
    with app.app_context():
        client = db.session.scalars(
            select(Client).filter_by(client_id="unordered-client")
        ).one()
        assert client.client_metadata["response_types"] == ["id_token token"]


def test_post_logout_redirect_uris(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    submit_with(
        form,
        rows={
            "post_logout_redirect_uris": [
                "https://client.test/a",
                "",
                "https://client.test/b",
            ]
        },
    )
    assert metadata_of(app, client["client_id"])["post_logout_redirect_uris"] == [
        "https://client.test/a",
        "https://client.test/b",
    ]
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    assert [form[f"post_logout_redirect_uris-{i}"].value for i in range(2)] == [
        "https://client.test/a",
        "https://client.test/b",
    ]
    submit_with(form, rows={"post_logout_redirect_uris": []})
    assert "post_logout_redirect_uris" not in metadata_of(app, client["client_id"])


def test_invalid_post_logout_redirect_uri(testapp):
    res = submit_new_client(testapp, post_logout_redirect_uris="ftp://client.test/a")
    assert res.html.select_one("#post_logout_redirect_uris-0-error")


@pytest.mark.parametrize("insecure_transport", [False])
def test_public_client_needs_https_post_logout_uris(testapp):
    res = submit_new_client(
        testapp,
        redirect_uris="https://client.test/callback",
        token_endpoint_auth_method="none",
        post_logout_redirect_uris="http://client.test/a",
    )
    error = res.html.select_one("#post_logout_redirect_uris-error")
    assert error.get_text(strip=True) == (
        "Each URI must be a valid URL. A public client needs https URLs."
    )


def test_post_logout_redirect_uri_with_userinfo(testapp):
    res = submit_new_client(
        testapp, post_logout_redirect_uris="https://user@client.test/a"
    )
    error = res.html.select_one("#post_logout_redirect_uris-0-error")
    assert error.get_text(strip=True) == (
        "Use an http or https URL, without fragment or user name."
    )


def test_stored_post_logout_uris_do_not_block_a_save_without_openid(
    app, testapp, client, configure
):
    with app.app_context():
        stored = db.session.scalars(
            select(Client).filter_by(client_id=client["client_id"])
        ).one()
        stored.set_client_metadata(
            {
                **stored.client_metadata,
                "token_endpoint_auth_method": "none",
                "post_logout_redirect_uris": ["http://client.test/a"],
            }
        )
        db.session.commit()

    configure(metadata={"scopes_supported": ["profile"]})
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form.submit().follow()
    assert metadata_of(app, client["client_id"])["post_logout_redirect_uris"] == [
        "http://client.test/a"
    ]


def test_no_post_logout_field_without_openid(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    res = testapp.get("/admin/en/clients/new")
    assert "post_logout_redirect_uris-0" not in res.forms["client"].fields
    assert not res.html.select("#post_logout_redirect_uris, #request_uris")
    for name in (
        "add_post_logout_uri",
        "remove_post_logout_uri",
        "add_request_uri",
        "remove_request_uri",
    ):
        assert name not in res.forms["client"].fields


def test_backchannel_logout_uri(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["backchannel_logout_uri"] = "https://client.test/backchannel"
    form.submit()
    assert (
        metadata_of(app, client["client_id"])["backchannel_logout_uri"]
        == "https://client.test/backchannel"
    )
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    assert form["backchannel_logout_uri"].value == "https://client.test/backchannel"
    form["backchannel_logout_uri"] = ""
    form.submit()
    assert "backchannel_logout_uri" not in metadata_of(app, client["client_id"])


def test_backchannel_logout_session_required(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["backchannel_logout_session_required"] = True
    form.submit()
    metadata = metadata_of(app, client["client_id"])
    assert metadata["backchannel_logout_session_required"] is True
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    assert form["backchannel_logout_session_required"].checked
    form["backchannel_logout_session_required"] = False
    form.submit()
    metadata = metadata_of(app, client["client_id"])
    assert "backchannel_logout_session_required" not in metadata


@pytest.mark.parametrize(
    "uri", ["https://client.test/backchannel#a", "ftp://client.test/backchannel"]
)
def test_invalid_backchannel_logout_uri(testapp, uri):
    res = submit_new_client(testapp, backchannel_logout_uri=uri)
    assert res.html.select_one("#backchannel_logout_uri-error")


@pytest.mark.parametrize("insecure_transport", [False])
def test_public_client_needs_https_backchannel_logout_uri(testapp):
    res = submit_new_client(
        testapp,
        redirect_uris="https://client.test/callback",
        token_endpoint_auth_method="none",
        backchannel_logout_uri="http://client.test/backchannel",
    )
    error = res.html.select_one("#backchannel_logout_uri-error")
    assert error.get_text(strip=True) == (
        "Must be a valid URL without a fragment. A public client needs an https URL."
    )


def test_stored_backchannel_logout_uri_does_not_block_a_save_without_openid(
    app, testapp, client, configure
):
    with app.app_context():
        stored = db.session.scalars(
            select(Client).filter_by(client_id=client["client_id"])
        ).one()
        stored.set_client_metadata(
            {
                **stored.client_metadata,
                "token_endpoint_auth_method": "none",
                "backchannel_logout_uri": "http://client.test/backchannel",
            }
        )
        db.session.commit()

    configure(metadata={"scopes_supported": ["profile"]})
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form.submit().follow()
    assert (
        metadata_of(app, client["client_id"])["backchannel_logout_uri"]
        == "http://client.test/backchannel"
    )


def test_no_backchannel_logout_field_without_openid(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    form = testapp.get("/admin/en/clients/new").forms["client"]
    assert "backchannel_logout_uri" not in form.fields
    assert "backchannel_logout_session_required" not in form.fields


def test_client_form_sections(testapp, client):
    res = testapp.get(f"/admin/en/clients/{client['client_id']}")
    headings = [h.get_text(strip=True) for h in res.html.select("#client section > h3")]
    assert headings == [
        "General",
        "Authorization",
        "Client authentication",
        "Client keys",
        "OpenID Connect",
    ]
    subheadings = [h.get_text(strip=True) for h in res.html.select("#client h4")]
    assert subheadings == ["ID tokens and UserInfo", "Request objects", "Logout"]
    assert section_of(res, "contacts") == "General"
    assert section_of(res, "scope") == "Authorization"
    assert section_of(res, "token_endpoint_auth_signing_alg") == "Client authentication"
    assert section_of(res, "jwks") == "Client keys"
    assert section_of(res, "backchannel_logout_session_required") == "OpenID Connect"


def test_new_client_id_comes_first(testapp):
    res = testapp.get("/admin/en/clients/new")
    first = res.html.select_one("#client section [id^=wrap-]")
    assert first["id"] == "wrap-client_id"


def test_client_form_without_openid_has_no_oidc_section(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    res = testapp.get("/admin/en/clients/new")
    headings = [h.get_text(strip=True) for h in res.html.select("#client section > h3")]
    assert "OpenID Connect" not in headings


def wrapper_hidden(res, field_id):
    return res.html.select_one(f"#wrap-{field_id}").has_attr("hidden")


def test_assertion_algorithm_follows_the_method(testapp, client):
    url = f"/admin/en/clients/{client['client_id']}"
    res = testapp.get(url)
    assert wrapper_hidden(res, "token_endpoint_auth_signing_alg")
    form = res.forms["client"]
    form["token_endpoint_auth_method"] = "private_key_jwt"
    res = htmx_post(form, "token_endpoint_auth_method")
    assert not wrapper_hidden(res, "token_endpoint_auth_signing_alg")


def test_sector_identifier_follows_the_subject_type(testapp, client, pairwise_server):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    assert wrapper_hidden(form.response, "sector_identifier_uri")
    form["subject_type"] = "pairwise"
    res = htmx_post(form, "subject_type")
    assert not wrapper_hidden(res, "sector_identifier_uri")


def test_session_required_follows_the_backchannel_uri(testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    assert wrapper_hidden(form.response, "backchannel_logout_session_required")
    form["backchannel_logout_uri"] = "https://client.test/logout"
    # The target listens to the typing: it sends the request itself.
    res = htmx_post(form, "backchannel_logout_session_required")
    assert not wrapper_hidden(res, "backchannel_logout_session_required")


def test_save_several_redirect_uris(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    submit_with(
        form, rows={"redirect_uris": ["https://a.test/cb", "", "https://b.test/cb"]}
    ).follow()
    metadata = stored(app, client["client_id"])["client_metadata"]
    assert metadata["redirect_uris"] == ["https://a.test/cb", "https://b.test/cb"]


def test_redirect_uri_error_shows_on_its_row(testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    res = submit_with(
        form, rows={"redirect_uris": ["https://a.test/cb", "https://b.test/cb#x"]}
    )
    assert res.html.select_one("#redirect_uris-1")["aria-invalid"] == "true"
    assert "fragment" in res.html.select_one("#redirect_uris-1-error").text
    assert not res.html.select_one("#redirect_uris-0").has_attr("aria-invalid")


def test_add_a_row_without_javascript(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    res = form.submit("add_redirect_uri")
    assert res.status_code == 200
    rows = res.html.select("#redirect_uris input[name^=redirect_uris-]")
    assert len(rows) == len(form.response.html.select("#redirect_uris input")) + 1


def test_remove_a_row_with_htmx(testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    params = [*form.submit_fields(), ("remove_redirect_uri", "0")]
    res = testapp.post(
        form.action,
        params,
        headers={"HX-Request": "true", "HX-Source": "#remove_redirect_uri"},
    )
    assert res.html.select_one("#redirect_uris")
    assert not res.html.select("#redirect_uris input[name^=redirect_uris-]")


def test_enter_saves_the_client_form(testapp, client):
    res = testapp.get(f"/admin/en/clients/{client['client_id']}")
    first = res.html.select_one("#client [type=submit]")
    assert first["name"] == "save"
    assert not first.has_attr("id")
    assert "default-submit" in first["class"]


def test_remove_a_row_without_javascript(app, testapp, client):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    before = stored(app, client["client_id"])["client_metadata"]
    res = submit_with(
        form,
        rows={"redirect_uris": ["https://a.test/cb"]},
        submitter="remove_redirect_uri",
    )
    assert res.status_code == 200
    assert not res.html.select("#redirect_uris input[name^=redirect_uris-]")
    assert stored(app, client["client_id"])["client_metadata"] == before


def test_stale_page_adds_a_row_to_a_deleted_list(testapp, client, configure):
    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    configure(metadata={"scopes_supported": ["profile"]})
    params = [*form.submit_fields(), ("add_request_uri", "")]
    res = testapp.post(
        form.action,
        params,
        headers={"HX-Request": "true", "HX-Source": "#add_request_uri"},
    )
    assert res.status_code < 500


def test_too_long_max_age(app, testapp):
    """The snapshot import refuses such a value, so the form does too."""
    form = new_client_form(testapp, default_max_age=str(MAX_LIFETIME + 1))
    assert text(form.submit(), "#default_max_age-error")


def test_stored_max_age_is_kept(app, testapp):
    """Dynamic registration accepts a longer age than the form."""
    client = make_client(
        app,
        client_id="long-age",
        client_secret="secret",
        metadata={
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_basic",
            "default_max_age": MAX_LIFETIME + 1,
        },
    )
    page = testapp.get(f"/admin/en/clients/{client['client_id']}")
    form = page.forms["client"]
    form["client_name"] = "Renamed"
    form.submit(status=302)
    with app.app_context():
        stored = db.session.scalars(
            select(Client).filter_by(client_id="long-age")
        ).one()
        assert stored.client_name == "Renamed"
        assert stored.client_metadata["default_max_age"] == MAX_LIFETIME + 1


def test_client_of_a_native_application(app, testapp):
    """Dynamic registration accepts the URIs of native applications (RFC 8252)."""
    native = {
        "redirect_uris": ["com.example.app://host/callback"],
        "post_logout_redirect_uris": ["com.example.app://host/logout"],
    }
    registered = testapp.post_json("/oauth/register", native, status=201).json
    url = f"/admin/en/clients/{registered['client_id']}"
    form = testapp.get(url).forms["client"]
    form["client_name"] = "Native"
    form.submit(status=302)
    with app.app_context():
        client = db.session.scalars(
            select(Client).filter_by(client_id=registered["client_id"])
        ).one()
        assert client.client_name == "Native"
        assert {key: client.client_metadata[key] for key in native} == native

    form = testapp.get(url).forms["client"]
    form["redirect_uris-0"] = "com.example.app://host/other"
    assert (
        "Use an http or https URL, without fragment or user name." in form.submit().text
    )


def test_stored_null_list(app, testapp, client):
    """The snapshot import accepts a null list."""
    with app.app_context():
        row = db.session.scalars(
            select(Client).filter_by(client_id=client["client_id"])
        ).one()
        row.set_client_metadata({**row.client_metadata, "redirect_uris": None})
        db.session.commit()

    form = testapp.get(f"/admin/en/clients/{client['client_id']}").forms["client"]
    form["redirect_uris-0"] = "com.example.app://host/callback"
    assert (
        "Use an http or https URL, without fragment or user name." in form.submit().text
    )


@pytest.mark.parametrize("name", ["client_uri", "jwks_uri", "redirect_uris"])
@pytest.mark.parametrize("url", ["https://a.test/#part", "https://user@a.test/"])
def test_url_that_the_snapshot_import_refuses(testapp, name, url):
    res = new_client_form(testapp, **{name: url}).submit()
    assert "Use an http or https URL, without fragment or user name." in res.text
