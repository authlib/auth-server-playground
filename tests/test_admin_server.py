import pytest

from auth_server_playground import keys
from auth_server_playground.forms import ServerForm
from auth_server_playground.settings import default_document
from auth_server_playground.store import current_document
from auth_server_playground.store import settings_row
from tests.utils import htmx_post
from tests.utils import section_of
from tests.utils import submit_with


def text(res, selector):
    return res.html.select_one(selector).get_text(" ", strip=True)


def revision(app):
    with app.app_context():
        return settings_row().revision


def test_admin_root_redirects_to_the_browser_language(testapp):
    assert testapp.get("/admin/").location.endswith("/admin/en/")
    res = testapp.get("/admin/", headers={"Accept-Language": "fr"})
    assert res.location.endswith("/admin/fr/")


def test_unknown_language(testapp):
    testapp.get("/admin/xx/", status=404)


def test_home_shows_the_endpoints(testapp):
    res = testapp.get("/admin/en/")
    assert "http://localhost/.well-known/oauth-authorization-server" in res
    assert res.html.select_one('input.copy-value[value="http://localhost/oauth/token"]')


def test_home_counts(testapp, client, public_client):
    res = testapp.get("/admin/en/")
    assert text(res, "#client-count") == "2"
    assert text(res, "#persona-count") == "2"


def test_home_warns_about_unsupported_client_values(testapp, client):
    res = testapp.get("/admin/en/")
    warning = text(res, '[data-type="warning"]')
    assert client["client_id"] in warning
    assert "password" in warning


def test_home_shows_the_persona(logged_in):
    res = logged_in.get("/admin/en/")
    assert "Alice Martin" in text(res, "header")


def test_save_server_settings(app, testapp):
    before = revision(app)
    form = testapp.get("/admin/en/server").forms["server"]
    form["grant_types_supported"] = ["authorization_code", "implicit"]
    form["response_types_supported"] = ["code", "token", "id_token"]
    form["response_modes_supported"] = ["query", "fragment"]
    form["access_token_lifetime"] = "60"
    res = form.submit().follow()
    assert 'data-type="success"' in res
    assert revision(app) == before + 1
    metadata = testapp.get("/.well-known/openid-configuration").json
    assert metadata["grant_types_supported"] == ["authorization_code", "implicit"]
    assert metadata["response_types_supported"] == ["code", "token", "id_token"]
    assert metadata["response_modes_supported"] == ["query", "fragment"]


def test_server_form_shows_the_stored_settings(testapp, configure):
    configure(settings={"refresh_token_lifetime": 600})
    form = testapp.get("/admin/en/server").forms["server"]
    assert form["refresh_token_lifetime"].value == "600"
    values = form.response.html.select(
        '#scopes_supported [data-combobox-values] input[type="hidden"]'
    )
    assert [value["value"] for value in values] == [
        "openid",
        "profile",
        "email",
        "address",
        "phone",
    ]


def test_invalid_lifetime_is_refused(app, testapp):
    before = revision(app)
    form = testapp.get("/admin/en/server").forms["server"]
    form["access_token_lifetime"] = "0"
    res = form.submit()
    assert res.status_int == 200
    assert revision(app) == before


@pytest.mark.parametrize("insecure_transport", [False])
def test_document_error_goes_to_its_field(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["issuer"] = "http://server.test"
    res = form.submit()
    issuer = text(res, "#wrap-issuer")
    assert "https" in issuer
    assert "authorization_endpoint" not in issuer


def test_document_error_without_field(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["token_endpoint_auth_methods_supported"] = ["none"]
    res = form.submit()
    assert "confidential" in text(res, "#wrap-token_endpoint_auth_methods_supported")


def test_preview(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["revocation_enabled"] = False
    res = testapp.post("/admin/en/server/preview", form.submit_fields())
    assert "revocation_endpoint" not in res
    assert "token_endpoint" in res


def test_preview_shows_form_errors(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["access_token_lifetime"] = "0"
    res = testapp.post("/admin/en/server/preview", form.submit_fields())
    assert 'role="alert"' in res


def test_preview_shows_document_errors(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["token_endpoint_auth_methods_supported"] = ["none"]
    res = testapp.post("/admin/en/server/preview", form.submit_fields())
    assert 'role="alert"' in res
    assert "token_endpoint_auth_methods_supported" in res


def test_preview_escapes_the_values_in_errors(testapp):
    res = testapp.post(
        "/admin/en/server/preview", {"scopes_supported-value": "<svg onload=alert(1)>"}
    )
    assert "&lt;svg" in res.text
    assert "<svg" not in res.text


def test_preview_without_scopes(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    fields = [
        (k, v) for k, v in form.submit_fields() if not k.startswith("scopes_supported-")
    ]
    res = testapp.post("/admin/en/server/preview", fields)
    assert "token_endpoint" in res


def test_metadata_order(testapp):
    res = testapp.get("/.well-known/oauth-authorization-server")
    assert list(res.json)[:2] == ["issuer", "authorization_endpoint"]


def test_admin_root_keeps_the_session_language(testapp):
    testapp.get("/admin/fr/")
    assert testapp.get("/admin/").location.endswith("/admin/fr/")


def test_restore_defaults(testapp, configure):
    configure(settings={"access_token_lifetime": 60})
    testapp.get("/admin/en/server").forms["defaults"].submit().follow()
    form = testapp.get("/admin/en/server").forms["server"]
    assert form["access_token_lifetime"].value == "3600"


def test_document_error_without_a_field_goes_on_top(app):
    with app.test_request_context():
        form = ServerForm.from_document(default_document())
        form.add_document_errors({"unknown": "An error without a field."})
        assert form.form_errors == ["An error without a field."]


def test_response_type_without_its_grant(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["grant_types_supported"] = ["client_credentials"]
    res = submit_with(form, picks={"scopes_supported": ["profile"]})
    assert "code needs the authorization_code grant." in text(
        res, "#wrap-response_types_supported"
    )


def test_copy_fields_have_a_label(testapp, client):
    for url in ("/admin/en/", f"/admin/en/clients/{client['client_id']}"):
        res = testapp.get(url)
        fields = res.html.select("input.copy-value")
        assert fields
        for field in fields:
            assert res.html.select_one(f'label[for="{field["id"]}"]')


def test_copy_button(testapp):
    res = testapp.get("/admin/en/")
    field = res.html.select_one("#token_endpoint-value")
    group = field.parent
    button = group.select_one("button[data-copy]")
    assert group["aria-labelledby"] == "token_endpoint-value-label"
    assert button["aria-label"] == "Copy token_endpoint"
    assert {span.get("data-when") for span in button.select("span")} == {
        None,
        "copied",
        "failed",
    }
    assert group.find_next_sibling()["role"] == "status"


def test_server_form_sets_the_openid_settings(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["id_token_signing_alg_values_supported"] = ["RS256", "Ed25519"]
    form["id_token_lifetime"] = "600"
    form.submit().follow()
    with app.app_context():
        document = current_document()
        assert document["metadata"]["id_token_signing_alg_values_supported"] == [
            "RS256",
            "Ed25519",
        ]
        assert document["settings"]["id_token_lifetime"] == 600
        assert keys.active_kid("Ed25519") is not None


def test_server_form_offers_unsigned_id_tokens(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["id_token_signing_alg_values_supported"] = ["RS256", "none"]
    form.submit().follow()
    with app.app_context():
        document = current_document()
        assert document["metadata"]["id_token_signing_alg_values_supported"] == [
            "none",
            "RS256",
        ]
        assert keys.active_kid("none") is None


def test_server_form_sets_the_userinfo_algorithms(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["userinfo_signing_alg_values_supported"] = ["RS256", "ES256"]
    form.submit().follow()
    with app.app_context():
        document = current_document()
        assert document["metadata"]["userinfo_signing_alg_values_supported"] == [
            "RS256",
            "ES256",
        ]
        assert keys.active_kid("ES256") is not None


def test_server_form_answers_in_json_only(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["userinfo_signing_alg_values_supported"] = []
    form.submit().follow()
    with app.app_context():
        document = current_document()
        assert document["metadata"]["userinfo_signing_alg_values_supported"] == []


def test_server_form_shows_the_rs256_error(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["id_token_signing_alg_values_supported"] = ["ES256"]
    res = form.submit()
    assert "RS256" in text(res, "#id_token_signing_alg_values_supported-error")


def test_home_shows_the_discovery_url(testapp):
    res = testapp.get("/admin/en/")
    assert "http://localhost/.well-known/openid-configuration" in res


def test_home_hides_the_discovery_url_without_openid(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    res = testapp.get("/admin/en/")
    assert "openid-configuration" not in res


def stored_settings(app):
    with app.app_context():
        return current_document()["settings"]


def test_token_mode_generates_a_token(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["registration"] = "token"
    res = form.submit().follow()
    token = stored_settings(app)["initial_access_token"]
    assert token
    assert res.html.select_one(f'input.copy-value[value="{token}"]')


def test_open_mode_keeps_the_token(app, testapp, configure):
    configure(settings={"registration": "token", "initial_access_token": "kept"})
    form = testapp.get("/admin/en/server").forms["server"]
    form["registration"] = "open"
    res = form.submit().follow()
    assert stored_settings(app)["initial_access_token"] == "kept"
    assert "kept" not in res


def test_renew_the_initial_access_token(app, testapp, configure):
    configure(settings={"registration": "token", "initial_access_token": "old"})
    res = testapp.get("/admin/en/server").forms["renew"].submit().follow()
    assert 'data-type="success"' in res
    assert stored_settings(app)["initial_access_token"] not in ("old", None)


def test_save_registration_settings(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["registration"] = "disabled"
    form["outbound_private_addresses"] = False
    form["require_signed_request_object"] = True
    form["request_object_signing_alg_values_supported"] = ["RS256"]
    form.submit().follow()
    with app.app_context():
        document = current_document()

    assert document["settings"]["registration"] == "disabled"
    assert document["settings"]["outbound_private_addresses"] is False
    assert document["metadata"]["require_signed_request_object"] is True
    assert document["metadata"]["request_object_signing_alg_values_supported"] == [
        "RS256"
    ]


def test_preview_in_token_mode(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["registration"] = "token"
    res = testapp.post("/admin/en/server/preview", form.submit_fields())
    assert 'role="alert"' not in res
    assert "token_endpoint" in res


def test_save_the_remaining_metadata(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["revocation_endpoint_auth_methods_supported"] = ["client_secret_basic"]
    form["prompt_values_supported"] = ["none", "login"]
    form["ui_locales_supported"] = ["fr"]
    form["claims_parameter_supported"] = False
    form["request_parameter_supported"] = False
    form["request_uri_parameter_supported"] = True
    form["require_request_uri_registration"] = False
    form["authorization_response_iss_parameter_supported"] = False
    form.submit().follow()
    with app.app_context():
        metadata = current_document()["metadata"]

    assert metadata["revocation_endpoint_auth_methods_supported"] == [
        "client_secret_basic"
    ]
    assert metadata["prompt_values_supported"] == ["none", "login"]
    assert metadata["ui_locales_supported"] == ["fr"]
    assert metadata["claims_parameter_supported"] is False
    assert metadata["request_parameter_supported"] is False
    assert metadata["request_uri_parameter_supported"] is True
    assert metadata["require_request_uri_registration"] is False
    assert metadata["authorization_response_iss_parameter_supported"] is False


def test_save_and_restore_keep_the_pairwise_salt(app, testapp):
    salt = stored_settings(app)["pairwise_salt"]
    form = testapp.get("/admin/en/server").forms["server"]
    form["access_token_lifetime"] = "60"
    form.submit().follow()
    assert stored_settings(app)["pairwise_salt"] == salt
    testapp.get("/admin/en/server").forms["defaults"].submit().follow()
    assert stored_settings(app)["pairwise_salt"] == salt


def test_server_page_does_not_show_the_pairwise_salt(app, testapp):
    salt = stored_settings(app)["pairwise_salt"]
    assert salt not in testapp.get("/admin/en/server")


def test_server_form_saves_the_subject_types(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["subject_types_supported"] = ["public", "pairwise"]
    form.submit().follow()
    with app.app_context():
        document = current_document()

    assert document["metadata"]["subject_types_supported"] == ["public", "pairwise"]


def test_end_session_switch(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    assert form["end_session_enabled"].checked
    form["end_session_enabled"] = False
    res = testapp.post("/admin/en/server/preview", form.submit_fields())
    assert "end_session_endpoint" not in res
    form.submit()
    assert (
        not testapp.get("/admin/en/server")
        .forms["server"]["end_session_enabled"]
        .checked
    )


def test_backchannel_logout_switch(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    assert form["backchannel_logout_enabled"].checked
    form["backchannel_logout_enabled"] = False
    res = testapp.post("/admin/en/server/preview", form.submit_fields())
    assert "backchannel_logout_supported" not in res
    form.submit()
    form = testapp.get("/admin/en/server").forms["server"]
    assert not form["backchannel_logout_enabled"].checked


def test_server_form_sections(testapp):
    res = testapp.get("/admin/en/server")
    headings = [h.get_text(strip=True) for h in res.html.select("#server section > h3")]
    assert headings == [
        "General",
        "Grants and responses",
        "Client authentication",
        "PKCE",
        "Tokens",
        "Revocation",
        "OpenID Connect",
        "Dynamic registration",
    ]
    subheadings = [h.get_text(strip=True) for h in res.html.select("#oidc-section h4")]
    assert subheadings == [
        "ID tokens and UserInfo",
        "Authorization requests",
        "Request objects",
        "Logout",
    ]
    assert section_of(res, "issuer") == "General"
    assert section_of(res, "scopes_supported") == "Grants and responses"
    assert section_of(res, "pkce_required") == "PKCE"
    assert section_of(res, "refresh_token_rotation") == "Tokens"
    assert section_of(res, "end_session_enabled") == "OpenID Connect"
    assert section_of(res, "outbound_private_addresses") == "Dynamic registration"


DEPENDENT_FIELDS = [
    "token_endpoint_auth_signing_alg_values_supported",
    "pkce_required",
    "refresh_token_rotation",
    "authorization_response_iss_parameter_supported",
    "revocation_endpoint_auth_methods_supported",
]


def is_hidden(res, field_id):
    return res.html.select_one(f"#wrap-{field_id}").has_attr("hidden")


def test_dependent_fields_shown_by_default(testapp):
    res = testapp.get("/admin/en/server")
    for field_id in DEPENDENT_FIELDS:
        assert not is_hidden(res, field_id)

    assert is_hidden(res, "require_request_uri_registration")
    assert not res.html.select_one("#oidc-section").has_attr("hidden")


def test_stored_settings_hide_their_dependent_fields(testapp, configure):
    configure(
        metadata={"token_endpoint_auth_methods_supported": ["client_secret_basic"]},
        settings={"revocation_enabled": False},
    )
    res = testapp.get("/admin/en/server")
    assert is_hidden(res, "token_endpoint_auth_signing_alg_values_supported")
    assert is_hidden(res, "revocation_endpoint_auth_methods_supported")


@pytest.mark.parametrize(
    ("source", "value", "target", "hidden"),
    [
        (
            "token_endpoint_auth_methods_supported",
            ["client_secret_basic"],
            "token_endpoint_auth_signing_alg_values_supported",
            False,
        ),
        (
            "revocation_endpoint_auth_methods_supported",
            ["client_secret_basic"],
            "token_endpoint_auth_signing_alg_values_supported",
            False,
        ),
        ("code_challenge_methods_supported", [], "pkce_required", True),
        (
            "grant_types_supported",
            ["client_credentials"],
            "refresh_token_rotation",
            True,
        ),
        (
            "grant_types_supported",
            ["client_credentials"],
            "authorization_response_iss_parameter_supported",
            True,
        ),
        (
            "revocation_enabled",
            False,
            "revocation_endpoint_auth_methods_supported",
            True,
        ),
        (
            "request_uri_parameter_supported",
            True,
            "require_request_uri_registration",
            False,
        ),
    ],
)
def test_source_change_renders_its_dependent_field(
    testapp, source, value, target, hidden
):
    form = testapp.get("/admin/en/server").forms["server"]
    form[source] = value
    res = htmx_post(form, source)
    assert res.html.select_one("form#server") is None
    assert res.html.select_one(f"#wrap-{target}").has_attr("hidden") is hidden
    # The main swap has the header. The other fields come in hx-partial elements.
    assert res.headers.get("HX-Retarget") == f"#wrap-{target}" or (
        f'hx-target="#wrap-{target}"' in res.text
    )


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ("revocation_endpoint_auth_methods_supported", ["client_secret_basic"]),
        ("revocation_enabled", False),
        ("token_endpoint_auth_methods_supported", ["client_secret_basic"]),
    ],
)
def test_assertion_algorithms_hide_without_any_jwt_method(testapp, source, value):
    form = testapp.get("/admin/en/server").forms["server"]
    form["token_endpoint_auth_methods_supported"] = ["client_secret_basic"]
    form["revocation_endpoint_auth_methods_supported"] = ["client_secret_basic"]
    if source == "revocation_enabled":
        form["revocation_endpoint_auth_methods_supported"] = ["private_key_jwt"]

    form[source] = value
    res = htmx_post(form, source)
    wrapper = res.html.select_one(
        "#wrap-token_endpoint_auth_signing_alg_values_supported"
    )
    assert wrapper.has_attr("hidden")


def test_error_shows_in_the_hidden_openid_section(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["id_token_lifetime"] = "0"
    res = submit_with(form, picks={"scopes_supported": ["profile"]})
    assert not res.html.select_one("#oidc-section").has_attr("hidden")
    assert not res.html.select_one("#wrap-id_token_lifetime").has_attr("hidden")
    assert res.html.select_one("#id_token_lifetime-error")


def test_server_form_has_no_browser_validation(testapp):
    res = testapp.get("/admin/en/server")
    assert res.html.select_one("form#server").has_attr("novalidate")


def test_one_change_renders_every_dependent_field(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["grant_types_supported"] = ["client_credentials"]
    res = htmx_post(form, "grant_types_supported")
    assert res.html.select_one("#wrap-authorization_response_iss_parameter_supported")
    assert 'hx-target="#wrap-refresh_token_rotation"' in res.text


def test_scopes_render_the_openid_section(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    res = htmx_post(
        form, "scopes_supported", picks={"scopes_supported": ["openid", "profile"]}
    )
    assert not res.html.select_one("section#oidc-section").has_attr("hidden")
    assert res.html.select_one("form#server") is None
    res = htmx_post(form, "scopes_supported", picks={"scopes_supported": ["profile"]})
    assert res.html.select_one("section#oidc-section").has_attr("hidden")


def test_scopes_combobox_is_the_trigger_source(testapp):
    res = testapp.get("/admin/en/server")
    combobox = res.html.select_one("div#scopes_supported[data-combobox]")
    assert combobox["hx-trigger"] == "combobox:change"
    assert combobox["hx-target"] == "#oidc-section"


def test_hidden_field_keeps_its_value(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["revocation_enabled"] = False
    form["revocation_endpoint_auth_methods_supported"] = ["client_secret_basic"]
    form["id_token_lifetime"] = "120"
    submit_with(form, picks={"scopes_supported": ["profile"]}).follow()
    with app.app_context():
        document = current_document()

    assert document["metadata"]["revocation_endpoint_auth_methods_supported"] == [
        "client_secret_basic"
    ]
    assert document["settings"]["id_token_lifetime"] == 120
    res = testapp.get("/admin/en/server")
    assert is_hidden(res, "revocation_endpoint_auth_methods_supported")
    assert res.html.select_one("#oidc-section").has_attr("hidden")


def scope_suggestions(res):
    return [button["data-value"] for button in res.html.select("button")]


def test_server_scopes_suggest_the_standard_scopes(testapp, configure):
    configure(metadata={"scopes_supported": []})
    form = testapp.get("/admin/en/server").forms["server"]
    form["scopes_supported-query"] = "o"
    res = htmx_post(form, "scopes_supported-suggestions")
    assert scope_suggestions(res) == [
        "openid",
        "offline_access",
        "profile",
        "phone",
        "o",
    ]
    form["scopes_supported-query"] = "open"
    res = htmx_post(form, "scopes_supported-suggestions")
    assert scope_suggestions(res)[0] == "openid"


def test_server_scopes_put_the_exact_match_first(testapp, configure):
    configure(metadata={"scopes_supported": []})
    form = testapp.get("/admin/en/server").forms["server"]
    form["scopes_supported-query"] = "OpenID"
    res = htmx_post(form, "scopes_supported-suggestions")
    assert scope_suggestions(res) == ["openid", "OpenID"]
    assert text(res, '[data-value="OpenID"]') == 'Add "OpenID"'


def test_server_scopes_leave_out_the_picked_scopes(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["scopes_supported-query"] = "o"
    res = htmx_post(form, "scopes_supported-suggestions")
    assert scope_suggestions(res) == ["offline_access", "o"]


def test_save_the_server_scopes(app, testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    submit_with(form, picks={"scopes_supported": ["openid", "custom:read"]}).follow()
    with app.app_context():
        assert current_document()["metadata"]["scopes_supported"] == [
            "openid",
            "custom:read",
        ]

    metadata = testapp.get("/.well-known/openid-configuration").json
    assert metadata["scopes_supported"] == ["openid", "custom:read"]


def test_server_scope_text_not_picked(app, testapp):
    before = revision(app)
    form = testapp.get("/admin/en/server").forms["server"]
    form["scopes_supported-query"] = "foo"
    res = submit_with(form)
    assert res.status_int == 200
    assert text(res, "#scopes_supported-error") == (
        "Choose a suggestion or clear the text."
    )
    query = res.html.select_one("#scopes_supported-query")
    assert query["aria-invalid"] == "true"
    assert query["aria-describedby"] == "scopes_supported-error"
    assert not res.html.select("#scopes_supported-suggestions [role=option]")
    assert revision(app) == before


@pytest.mark.parametrize("scope", ['a"b', "a\\b", "lecture:é"])
def test_invalid_server_scope_syntax(app, testapp, scope):
    before = revision(app)
    form = testapp.get("/admin/en/server").forms["server"]
    res = submit_with(form, picks={"scopes_supported": ["openid", scope]})
    assert res.status_int == 200
    assert text(res, "#scopes_supported-error") == (
        f'Invalid scopes: {scope}. A scope has no space, no " and no \\.'
    )
    assert revision(app) == before


def test_stored_server_scopes_skip_the_syntax_check(app, testapp, configure):
    configure(metadata={"scopes_supported": ["openid", "lecture:é"]})
    form = testapp.get("/admin/en/server").forms["server"]
    form["access_token_lifetime"] = "60"
    assert submit_with(form).status_int == 302
    with app.app_context():
        document = current_document()

    assert document["metadata"]["scopes_supported"] == ["openid", "lecture:é"]
    assert document["settings"]["access_token_lifetime"] == 60


def test_combobox_without_javascript_keeps_the_preview(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["scopes_supported-query"] = "offline"
    res = submit_with(form, submitter="scopes_supported-search")
    assert res.status_int == 200
    options = res.html.select("#scopes_supported-suggestions [role=option]")
    assert "offline_access" in [option["data-value"] for option in options]
    assert "token_endpoint" in text(res, "#metadata-preview")

    form = res.forms["server"]
    params = [*form.submit_fields(), ("scopes_supported-suggestions", "offline_access")]
    res = testapp.post(form.action, params)
    assert res.status_int == 200
    picked = res.html.select('input[name="scopes_supported-value"]')
    assert "offline_access" in [field["value"] for field in picked]
    assert "token_endpoint" in text(res, "#metadata-preview")


def test_preview_ignores_the_scope_text_not_picked(testapp):
    form = testapp.get("/admin/en/server").forms["server"]
    form["scopes_supported-query"] = "foo"
    res = testapp.post("/admin/en/server/preview", form.submit_fields())
    assert 'role="alert"' not in res
    assert '"foo"' not in res
    assert "token_endpoint" in res


def test_preview_follows_the_scopes_combobox(testapp):
    res = testapp.get("/admin/en/server")
    form = res.html.select_one("form#server")
    assert form["hx-trigger"] == (
        "input delay:500ms target:':not([role=combobox])', combobox:change"
    )


def test_server_form_saves_on_enter(testapp):
    res = testapp.get("/admin/en/server")
    first = res.html.select_one("form#server").select_one("button, input[type=submit]")
    assert first["name"] == "save"
    assert "default-submit" in first["class"]


def test_server_scopes_label_points_at_the_query_input(testapp):
    res = testapp.get("/admin/en/server")
    label = res.html.select_one("#wrap-scopes_supported label")
    assert label["for"] == "scopes_supported-query"
