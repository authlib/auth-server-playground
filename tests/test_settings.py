import pytest

from auth_server_playground.i18n import available_language_codes
from auth_server_playground.settings import CLIENT_JWT_ALGORITHMS
from auth_server_playground.settings import MAX_LIFETIME
from auth_server_playground.settings import REQUEST_OBJECT_ALGORITHMS
from auth_server_playground.settings import RESPONSE_TYPES
from auth_server_playground.settings import UI_LOCALES
from auth_server_playground.settings import InvalidDocument
from auth_server_playground.settings import claims_supported
from auth_server_playground.settings import default_document
from auth_server_playground.settings import default_response_mode
from auth_server_playground.settings import fill_initial_access_token
from auth_server_playground.settings import grant_types_of
from auth_server_playground.settings import inactive_keys
from auth_server_playground.settings import is_oidc_enabled
from auth_server_playground.settings import published_metadata
from auth_server_playground.settings import signing_algorithms
from auth_server_playground.settings import unsupported_values
from auth_server_playground.settings import validate_document

URLS = {
    "authorization_endpoint": "https://server.test/oauth/authorize",
    "token_endpoint": "https://server.test/oauth/token",
    "revocation_endpoint": "https://server.test/oauth/revoke",
    "registration_endpoint": "https://server.test/oauth/register",
    "userinfo_endpoint": "https://server.test/oauth/userinfo",
    "jwks_uri": "https://server.test/oauth/jwks",
    "end_session_endpoint": "https://server.test/oauth/end-session",
}


def changed(metadata=None, settings=None):
    document = default_document()
    document["metadata"].update(metadata or {})
    document["settings"].update(settings or {})
    return document


def test_published_userinfo_endpoint():
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    assert metadata["userinfo_endpoint"] == URLS["userinfo_endpoint"]


def test_no_userinfo_endpoint_without_openid():
    document = changed(metadata={"scopes_supported": ["profile"]})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "userinfo_endpoint" not in metadata


def test_published_end_session_endpoint():
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    assert metadata["end_session_endpoint"] == URLS["end_session_endpoint"]


@pytest.mark.parametrize(
    "document",
    [
        changed(settings={"end_session_enabled": False}),
        changed(metadata={"scopes_supported": ["profile"]}),
    ],
)
def test_no_end_session_endpoint(document):
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "end_session_endpoint" not in metadata


def test_published_backchannel_logout():
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    assert metadata["backchannel_logout_supported"] is True
    assert metadata["backchannel_logout_session_supported"] is True


@pytest.mark.parametrize(
    "document",
    [
        changed(settings={"backchannel_logout_enabled": False}),
        changed(metadata={"scopes_supported": ["profile"]}),
    ],
)
def test_no_backchannel_logout(document):
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "backchannel_logout_supported" not in metadata
    assert "backchannel_logout_session_supported" not in metadata


def test_backchannel_logout_does_not_need_the_end_session_endpoint():
    document = changed(settings={"end_session_enabled": False})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["backchannel_logout_supported"] is True


def test_backchannel_logout_setting_is_a_boolean():
    document = changed(settings={"backchannel_logout_enabled": "yes"})
    assert errors_of(document)["backchannel_logout_enabled"] == "true or false."


def errors_of(document):
    with pytest.raises(InvalidDocument) as excinfo:
        validate_document(document)

    return excinfo.value.errors


def test_default_document_follows_rfc_9700():
    document = default_document()
    assert document["metadata"]["grant_types_supported"] == [
        "authorization_code",
        "refresh_token",
        "client_credentials",
    ]
    assert document["metadata"]["code_challenge_methods_supported"] == ["S256"]
    assert document["settings"]["pkce_required"] == "all"
    assert document["settings"]["refresh_token_rotation"] is True
    assert document["settings"]["refresh_token_lifetime"] == 14 * 24 * 3600
    validate_document(document)


def test_default_document_is_a_copy():
    default_document()["metadata"]["scopes_supported"].append("admin")
    assert "admin" not in default_document()["metadata"]["scopes_supported"]


def test_grant_types_of_a_response_type():
    assert grant_types_of("code") == ["authorization_code"]
    assert grant_types_of("token id_token") == ["implicit"]
    assert grant_types_of("id_token code") == ["authorization_code", "implicit"]
    assert grant_types_of("device") is None


def test_default_response_mode():
    assert default_response_mode("code") == "query"
    assert default_response_mode("token") == "fragment"
    assert default_response_mode("code id_token") == "fragment"


def test_response_modes_default():
    metadata = default_document()["metadata"]
    assert metadata["response_modes_supported"] == ["query", "fragment", "form_post"]


def test_response_type_needs_its_grant():
    document = changed(metadata={"response_types_supported": ["code", "token"]})
    assert errors_of(document) == {
        "response_types_supported": "token needs the implicit grant."
    }


def test_hybrid_response_type_needs_the_code_grant():
    document = changed(
        metadata={
            "grant_types_supported": ["implicit", "client_credentials"],
            "response_types_supported": ["code id_token"],
            "scopes_supported": ["openid"],
        }
    )
    assert errors_of(document) == {
        "response_types_supported": (
            "code id_token needs the authorization_code grant."
        )
    }


def test_id_token_response_type_needs_openid():
    document = changed(
        metadata={
            "grant_types_supported": ["authorization_code", "implicit"],
            "response_types_supported": ["code", "id_token"],
            "scopes_supported": ["profile"],
        }
    )
    assert errors_of(document) == {
        "response_types_supported": "id_token needs OpenID Connect."
    }


def test_hybrid_response_type_needs_openid():
    document = changed(
        metadata={
            "grant_types_supported": ["authorization_code", "implicit"],
            "response_types_supported": ["code", "code token"],
            "scopes_supported": ["profile"],
        }
    )
    assert errors_of(document) == {
        "response_types_supported": "code token needs OpenID Connect."
    }


def test_oauth_response_types_without_openid():
    document = changed(
        metadata={
            "grant_types_supported": ["authorization_code", "implicit"],
            "response_types_supported": ["code", "token"],
            "scopes_supported": ["profile"],
        }
    )
    validate_document(document)


def test_every_response_type_with_its_grants():
    document = changed(
        metadata={
            "grant_types_supported": ["authorization_code", "implicit"],
            "response_types_supported": list(RESPONSE_TYPES),
        }
    )
    validate_document(document)


def test_response_type_needs_its_default_response_mode():
    document = changed(metadata={"response_modes_supported": ["fragment"]})
    assert errors_of(document) == {
        "response_modes_supported": "code answers with query by default."
    }


def test_unknown_response_mode():
    document = changed(metadata={"response_modes_supported": ["query", "jwt"]})
    assert "response_modes_supported" in errors_of(document)


def test_empty_response_modes_without_response_types():
    document = changed(
        metadata={
            "grant_types_supported": ["client_credentials"],
            "response_types_supported": [],
            "response_modes_supported": [],
        }
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "response_modes_supported" not in metadata


def test_response_modes_are_published():
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    assert metadata["response_modes_supported"] == ["query", "fragment", "form_post"]


@pytest.mark.parametrize(
    "key,value",
    [
        ("grant_types_supported", ["device_code"]),
        ("token_endpoint_auth_methods_supported", ["tls_client_auth"]),
        ("code_challenge_methods_supported", ["S512"]),
        ("response_types_supported", "code"),
        ("scopes_supported", ["two words"]),
        ("scopes_supported", "profile"),
        ("issuer", 42),
        ("issuer", "nope"),
        ("issuer", "ftp://server.test"),
        ("id_token_signing_alg_values_supported", ["EdDSA"]),
        ("id_token_signing_alg_values_supported", "RS256"),
    ],
)
def test_invalid_metadata_values_are_refused(key, value):
    assert key in errors_of(changed(metadata={key: value}))


@pytest.mark.parametrize(
    "key,value",
    [
        ("pkce_required", "never"),
        ("revocation_enabled", "yes"),
        ("end_session_enabled", "yes"),
        ("backchannel_logout_enabled", "yes"),
        ("refresh_token_rotation", 1),
        ("access_token_lifetime", 0),
        ("access_token_lifetime", True),
        ("access_token_lifetime", "3600"),
        ("refresh_token_lifetime", 0),
        ("refresh_token_lifetime", None),
        ("refresh_token_lifetime", 366 * 24 * 3600),
        ("access_token_lifetime", 10**10),
        ("id_token_lifetime", 0),
        ("id_token_lifetime", MAX_LIFETIME + 1),
        ("id_token_lifetime", True),
    ],
)
def test_invalid_settings_are_refused(key, value):
    assert key in errors_of(changed(settings={key: value}))


def test_unknown_keys_are_refused():
    document = default_document()
    document["metadata"]["jwks_uri"] = "https://server.test/jwks"
    document["settings"]["color"] = "mauve"
    errors = errors_of(document)
    assert "jwks_uri" in errors
    assert "color" in errors


def test_missing_keys_are_refused():
    document = default_document()
    del document["metadata"]["issuer"]
    assert "issuer" in errors_of(document)


@pytest.mark.parametrize("document", [{"metadata": {}}, []])
def test_document_needs_metadata_and_settings(document):
    assert "document" in errors_of(document)


@pytest.mark.parametrize("insecure_transport", [False])
def test_issuer_uses_https(app):
    errors = errors_of(changed(metadata={"issuer": "http://server.test"}))
    assert "issuer" in errors


def test_https_issuer():
    validate_document(changed(metadata={"issuer": "https://server.test"}))


def test_published_metadata_computes_the_endpoints():
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    assert metadata["issuer"] == "https://server.test"
    assert metadata["authorization_endpoint"] == URLS["authorization_endpoint"]
    assert metadata["token_endpoint"] == URLS["token_endpoint"]
    assert metadata["revocation_endpoint"] == URLS["revocation_endpoint"]
    assert metadata["revocation_endpoint_auth_methods_supported"] == [
        "client_secret_basic",
        "client_secret_post",
        "none",
        "private_key_jwt",
        "client_secret_jwt",
    ]


def test_published_metadata_uses_the_configured_issuer():
    document = changed(metadata={"issuer": "https://issuer.test"})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["issuer"] == "https://issuer.test"


def test_published_metadata_leaves_out_disabled_endpoints():
    document = changed(
        metadata={
            "grant_types_supported": ["client_credentials"],
            "response_types_supported": [],
        },
        settings={"revocation_enabled": False},
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "authorization_endpoint" not in metadata
    assert "revocation_endpoint" not in metadata
    assert "revocation_endpoint_auth_methods_supported" not in metadata
    assert metadata["response_types_supported"] == []


def test_published_metadata_without_token_endpoint():
    document = changed(
        metadata={
            "grant_types_supported": ["implicit"],
            "response_types_supported": ["token"],
        },
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "token_endpoint" not in metadata


def test_published_metadata_leaves_out_empty_lists():
    document = changed(metadata={"code_challenge_methods_supported": []})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "code_challenge_methods_supported" not in metadata


def test_unsupported_values():
    client_metadata = {
        "grant_types": ["authorization_code", "password"],
        "response_types": ["code", "token"],
        "token_endpoint_auth_method": "tls_client_auth",
        "scope": "profile admin",
    }
    assert unsupported_values(client_metadata, default_document()) == {
        "grant_types": ["password"],
        "response_types": ["token"],
        "token_endpoint_auth_method": ["tls_client_auth"],
        "scope": ["admin"],
    }


def test_no_unsupported_values():
    client_metadata = {"grant_types": ["client_credentials"], "scope": "profile"}
    assert unsupported_values(client_metadata, default_document()) == {}


def test_any_scope_is_supported_without_scopes_supported():
    document = changed(metadata={"scopes_supported": []})
    assert unsupported_values({"scope": "admin"}, document) == {}


def test_client_credentials_needs_a_confidential_method():
    document = changed(metadata={"token_endpoint_auth_methods_supported": ["none"]})
    assert "token_endpoint_auth_methods_supported" in errors_of(document)


@pytest.mark.parametrize("part", ["metadata", "settings"])
def test_parts_must_be_objects(part):
    document = default_document()
    document[part] = []
    with pytest.raises(InvalidDocument):
        validate_document(document)


def test_token_endpoint_needs_a_method():
    document = default_document()
    document["metadata"].update(
        grant_types_supported=["authorization_code"],
        token_endpoint_auth_methods_supported=[],
    )
    with pytest.raises(InvalidDocument) as excinfo:
        validate_document(document)

    assert "token_endpoint_auth_methods_supported" in excinfo.value.errors


def test_implicit_only_needs_no_method():
    document = default_document()
    document["metadata"].update(
        scopes_supported=["profile"],
        grant_types_supported=["implicit"],
        response_types_supported=["token"],
        token_endpoint_auth_methods_supported=[],
        code_challenge_methods_supported=[],
    )
    validate_document(document)


def test_default_document_enables_openid_connect():
    document = default_document()
    assert document["metadata"]["scopes_supported"] == [
        "openid",
        "profile",
        "email",
        "address",
        "phone",
    ]
    assert document["metadata"]["id_token_signing_alg_values_supported"] == ["RS256"]
    assert document["settings"]["id_token_lifetime"] == 3600
    assert is_oidc_enabled(document)


def test_published_openid_metadata():
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    assert metadata["jwks_uri"] == URLS["jwks_uri"]
    assert metadata["subject_types_supported"] == ["public"]
    assert metadata["id_token_signing_alg_values_supported"] == ["RS256"]
    assert metadata["prompt_values_supported"] == [
        "none",
        "login",
        "consent",
        "select_account",
    ]
    assert metadata["ui_locales_supported"] == ["en", "fr"]
    assert metadata["claims_supported"][:4] == ["sub", "iss", "auth_time", "acr"]
    assert {"name", "email", "address", "phone_number"} <= set(
        metadata["claims_supported"]
    )
    assert metadata["claims_parameter_supported"] is True
    assert metadata["request_parameter_supported"] is True
    assert metadata["request_uri_parameter_supported"] is False
    assert "require_request_uri_registration" not in metadata
    assert metadata["request_object_signing_alg_values_supported"] == (
        REQUEST_OBJECT_ALGORITHMS
    )


def test_userinfo_algorithms_are_published():
    document = default_document()
    assert document["metadata"]["userinfo_signing_alg_values_supported"] == ["RS256"]
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["userinfo_signing_alg_values_supported"] == ["RS256"]


def test_no_userinfo_algorithm_is_left_out():
    document = changed(metadata={"userinfo_signing_alg_values_supported": []})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "userinfo_signing_alg_values_supported" not in metadata


@pytest.mark.parametrize("value", [["HS256"], ["none"], "RS256"])
def test_invalid_userinfo_algorithms(value):
    errors = errors_of(
        changed(metadata={"userinfo_signing_alg_values_supported": value})
    )
    assert "userinfo_signing_alg_values_supported" in errors


def test_signing_algorithms_follow_the_algorithm_order():
    document = changed(
        metadata={
            "id_token_signing_alg_values_supported": ["RS256"],
            "userinfo_signing_alg_values_supported": ["ES256", "RS256"],
        }
    )
    assert signing_algorithms(document) == ["RS256", "ES256"]


def test_unsigned_id_tokens_are_valid_with_rs256():
    document = changed(
        metadata={"id_token_signing_alg_values_supported": ["RS256", "none"]}
    )
    validate_document(document)


def test_unsigned_id_tokens_need_rs256():
    document = changed(metadata={"id_token_signing_alg_values_supported": ["none"]})
    assert "id_token_signing_alg_values_supported" in errors_of(document)


def test_none_needs_no_signing_key():
    document = changed(
        metadata={"id_token_signing_alg_values_supported": ["RS256", "none"]}
    )
    assert signing_algorithms(document) == ["RS256"]


def test_claims_follow_the_scopes():
    assert claims_supported(["openid", "email"]) == [
        "sub",
        "iss",
        "auth_time",
        "acr",
        "email",
        "email_verified",
    ]


def test_oauth_metadata_without_openid():
    document = changed(
        metadata={
            "scopes_supported": ["profile"],
            "request_uri_parameter_supported": True,
        }
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert not is_oidc_enabled(document)
    for key in (
        "jwks_uri",
        "subject_types_supported",
        "claims_supported",
        "id_token_signing_alg_values_supported",
        "userinfo_signing_alg_values_supported",
        "prompt_values_supported",
        "ui_locales_supported",
        "claims_parameter_supported",
        "request_parameter_supported",
        "request_uri_parameter_supported",
        "require_request_uri_registration",
        "request_object_signing_alg_values_supported",
    ):
        assert key not in metadata


def test_openid_needs_rs256():
    errors = errors_of(
        changed(metadata={"id_token_signing_alg_values_supported": ["ES256"]})
    )
    assert "id_token_signing_alg_values_supported" in errors


def test_openid_needs_the_authorization_code_grant():
    errors = errors_of(
        changed(
            metadata={
                "grant_types_supported": ["client_credentials"],
                "response_types_supported": [],
            }
        )
    )
    assert "grant_types_supported" in errors


def test_rs256_is_not_needed_without_openid():
    validate_document(
        changed(
            metadata={
                "scopes_supported": ["profile"],
                "id_token_signing_alg_values_supported": ["ES256"],
            }
        )
    )


def test_ui_locales_are_the_translations(app):
    with app.app_context():
        assert UI_LOCALES == sorted(available_language_codes())


def test_rfc_8414_keys_are_checked_with_openid():
    document = changed(metadata={"issuer": "http://server.test"})
    assert is_oidc_enabled(document)
    assert "revocation_endpoint" in errors_of(document)


def test_unsupported_id_token_algorithm():
    client_metadata = {"id_token_signed_response_alg": "ES256"}
    assert unsupported_values(client_metadata, default_document()) == {
        "id_token_signed_response_alg": ["ES256"]
    }


def test_id_token_algorithm_without_openid():
    document = changed(metadata={"scopes_supported": ["profile"]})
    client_metadata = {"id_token_signed_response_alg": "ES256"}
    assert unsupported_values(client_metadata, document) == {}


def test_unsupported_userinfo_algorithm():
    client_metadata = {"userinfo_signed_response_alg": "ES256"}
    assert unsupported_values(client_metadata, default_document()) == {
        "userinfo_signed_response_alg": ["ES256"]
    }


def test_supported_userinfo_algorithm():
    client_metadata = {"userinfo_signed_response_alg": "RS256"}
    assert unsupported_values(client_metadata, default_document()) == {}


def test_userinfo_algorithm_without_openid():
    document = changed(metadata={"scopes_supported": ["profile"]})
    client_metadata = {"userinfo_signed_response_alg": "ES256"}
    assert unsupported_values(client_metadata, document) == {}


def test_default_registration_settings():
    document = default_document()
    assert document["settings"]["registration"] == "open"
    assert document["settings"]["initial_access_token"] is None
    assert document["settings"]["outbound_private_addresses"] is False
    assert document["metadata"]["require_signed_request_object"] is False
    assert (
        document["metadata"]["token_endpoint_auth_signing_alg_values_supported"]
        == CLIENT_JWT_ALGORITHMS
    )
    assert (
        document["metadata"]["request_object_signing_alg_values_supported"]
        == REQUEST_OBJECT_ALGORITHMS
    )


def test_published_request_object_metadata():
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    assert metadata["request_object_signing_alg_values_supported"] == [
        "none",
        "RS256",
        "PS256",
        "ES256",
        "Ed25519",
        "HS256",
    ]
    assert metadata["require_signed_request_object"] is False


def test_request_uri_defaults():
    metadata = default_document()["metadata"]
    assert metadata["request_uri_parameter_supported"] is False
    assert metadata["require_request_uri_registration"] is True


def test_request_uri_registration_is_published_with_request_uri():
    document = changed(metadata={"request_uri_parameter_supported": True})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["request_uri_parameter_supported"] is True
    assert metadata["require_request_uri_registration"] is True


def test_request_object_metadata_needs_openid():
    document = changed(metadata={"scopes_supported": ["profile"]})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "request_object_signing_alg_values_supported" not in metadata
    assert "require_signed_request_object" not in metadata


def test_client_jwt_algorithms_need_a_jwt_method():
    document = changed(
        metadata={"token_endpoint_auth_methods_supported": ["client_secret_basic"]}
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "token_endpoint_auth_signing_alg_values_supported" not in metadata


def test_client_jwt_algorithms_are_published_with_a_jwt_method():
    document = changed(
        metadata={
            "token_endpoint_auth_methods_supported": ["private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        }
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["token_endpoint_auth_signing_alg_values_supported"] == ["ES256"]
    assert metadata["revocation_endpoint_auth_signing_alg_values_supported"] == [
        "ES256"
    ]


@pytest.mark.parametrize(
    "key,value",
    [
        ("token_endpoint_auth_signing_alg_values_supported", ["none"]),
        ("token_endpoint_auth_signing_alg_values_supported", ["HS512"]),
        ("request_object_signing_alg_values_supported", ["EdDSA"]),
        ("require_signed_request_object", "no"),
        ("request_uri_parameter_supported", "yes"),
        ("require_request_uri_registration", None),
    ],
)
def test_invalid_registration_metadata_is_refused(key, value):
    assert key in errors_of(changed(metadata={key: value}))


@pytest.mark.parametrize(
    "settings,key",
    [
        ({"registration": "maybe"}, "registration"),
        ({"initial_access_token": 42}, "initial_access_token"),
        ({"registration": "token"}, "initial_access_token"),
        ({"registration": "token", "initial_access_token": ""}, "initial_access_token"),
        ({"outbound_private_addresses": "yes"}, "outbound_private_addresses"),
    ],
)
def test_invalid_registration_settings_are_refused(settings, key):
    assert key in errors_of(changed(settings=settings))


def test_token_mode_with_a_token():
    validate_document(
        changed(settings={"registration": "token", "initial_access_token": "iat"})
    )


def test_missing_settings_are_refused():
    document = default_document()
    del document["settings"]["initial_access_token"]
    assert "initial_access_token" in errors_of(document)


def test_unsupported_client_algorithms():
    document = changed(
        metadata={
            "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
            "request_object_signing_alg_values_supported": ["none"],
        }
    )
    values = unsupported_values(
        {
            "token_endpoint_auth_signing_alg": "PS256",
            "request_object_signing_alg": "RS256",
        },
        document,
    )
    assert values == {
        "token_endpoint_auth_signing_alg": ["PS256"],
        "request_object_signing_alg": ["RS256"],
    }


def test_request_object_algorithm_without_openid_is_not_reported():
    document = changed(metadata={"scopes_supported": ["profile"]})
    assert unsupported_values({"request_object_signing_alg": "RS256"}, document) == {}


def test_published_client_jwt_algorithms():
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    algorithms = ["RS256", "PS256", "ES256", "Ed25519", "HS256"]
    assert metadata["token_endpoint_auth_signing_alg_values_supported"] == algorithms
    assert (
        metadata["revocation_endpoint_auth_signing_alg_values_supported"] == algorithms
    )


def test_jwt_methods_need_algorithms():
    document = changed(
        metadata={"token_endpoint_auth_signing_alg_values_supported": []}
    )
    assert "token_endpoint_auth_signing_alg_values_supported" in errors_of(document)


def test_fixed_metadata_is_configurable():
    document = changed(
        metadata={
            "prompt_values_supported": ["none", "login"],
            "ui_locales_supported": ["fr"],
            "claims_parameter_supported": False,
            "request_parameter_supported": False,
        }
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["prompt_values_supported"] == ["none", "login"]
    assert metadata["ui_locales_supported"] == ["fr"]
    assert metadata["claims_parameter_supported"] is False
    assert metadata["request_parameter_supported"] is False


def test_revocation_methods():
    document = changed(
        metadata={"revocation_endpoint_auth_methods_supported": ["client_secret_basic"]}
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["revocation_endpoint_auth_methods_supported"] == [
        "client_secret_basic"
    ]
    assert "revocation_endpoint_auth_signing_alg_values_supported" not in metadata


def test_revocation_signing_algorithms_follow_the_revocation_methods():
    document = changed(
        metadata={
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["private_key_jwt"],
        }
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["revocation_endpoint_auth_signing_alg_values_supported"]


def test_revocation_methods_need_the_endpoint():
    document = changed(settings={"revocation_enabled": False})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "revocation_endpoint_auth_methods_supported" not in metadata


@pytest.mark.parametrize(
    "key,value",
    [
        ("prompt_values_supported", ["create"]),
        ("ui_locales_supported", ["de"]),
        ("claims_parameter_supported", "yes"),
        ("request_parameter_supported", None),
        ("revocation_endpoint_auth_methods_supported", ["tls_client_auth"]),
    ],
)
def test_invalid_fixed_metadata(key, value):
    assert key in errors_of(changed(metadata={key: value}))


def test_revocation_needs_a_method():
    document = changed(metadata={"revocation_endpoint_auth_methods_supported": []})
    errors = errors_of(document)
    assert "revocation_endpoint_auth_methods_supported" in errors


def test_revocation_without_methods_is_valid_when_disabled():
    document = changed(
        metadata={"revocation_endpoint_auth_methods_supported": []},
        settings={"revocation_enabled": False},
    )
    validate_document(document)


def test_revocation_signing_algorithms_need_a_jwt_method():
    document = changed(
        metadata={
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
        }
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "revocation_endpoint_auth_signing_alg_values_supported" not in metadata


@pytest.mark.parametrize(
    "metadata, settings",
    [
        ({"token_endpoint_auth_methods_supported": ["private_key_jwt"]}, {}),
        ({"revocation_endpoint_auth_methods_supported": ["private_key_jwt"]}, {}),
    ],
)
def test_private_key_jwt_needs_an_asymmetric_algorithm(metadata, settings):
    document = changed(
        {
            **metadata,
            "token_endpoint_auth_signing_alg_values_supported": ["HS256"],
        },
        settings,
    )
    assert errors_of(document) == {
        "token_endpoint_auth_signing_alg_values_supported": (
            "private_key_jwt needs an asymmetric algorithm."
        )
    }


@pytest.mark.parametrize(
    "metadata",
    [
        {"token_endpoint_auth_methods_supported": ["client_secret_jwt"]},
        {"revocation_endpoint_auth_methods_supported": ["client_secret_jwt"]},
    ],
)
def test_client_secret_jwt_needs_an_hmac_algorithm(metadata):
    document = changed(
        {**metadata, "token_endpoint_auth_signing_alg_values_supported": ["RS256"]}
    )
    assert errors_of(document) == {
        "token_endpoint_auth_signing_alg_values_supported": (
            "client_secret_jwt needs an HMAC algorithm."
        )
    }


def test_jwt_algorithms_are_free_without_a_jwt_method():
    document = changed(
        {
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": [],
        },
        {"revocation_enabled": False},
    )
    validate_document(document)


def test_signed_request_objects_need_the_request_parameter():
    document = changed(
        {"require_signed_request_object": True, "request_parameter_supported": False}
    )
    assert errors_of(document) == {
        "require_signed_request_object": (
            "Signed request objects need the request parameter."
        )
    }


def test_signed_request_objects_need_an_algorithm_other_than_none():
    document = changed(
        {
            "require_signed_request_object": True,
            "request_object_signing_alg_values_supported": ["none"],
        }
    )
    assert errors_of(document) == {
        "require_signed_request_object": (
            "Signed request objects need an algorithm other than none."
        )
    }


def test_default_document_has_a_random_pairwise_salt():
    first = default_document()["settings"]["pairwise_salt"]
    assert first
    assert first != default_document()["settings"]["pairwise_salt"]


@pytest.mark.parametrize("salt", ["", None, 42])
def test_invalid_pairwise_salt_is_refused(salt):
    assert "pairwise_salt" in errors_of(changed(settings={"pairwise_salt": salt}))


def test_subject_types_are_public_by_default():
    document = default_document()
    assert document["metadata"]["subject_types_supported"] == ["public"]
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["subject_types_supported"] == ["public"]


def test_pairwise_subject_type_is_published():
    document = changed(metadata={"subject_types_supported": ["public", "pairwise"]})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert metadata["subject_types_supported"] == ["public", "pairwise"]


@pytest.mark.parametrize("value", [[], ["unknown"], "public"])
def test_invalid_subject_types_are_refused(value):
    document = changed(metadata={"subject_types_supported": value})
    assert "subject_types_supported" in errors_of(document)


def test_subject_types_are_hidden_without_openid():
    document = changed(metadata={"scopes_supported": ["profile"]})
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "subject_types_supported" not in metadata


def test_pairwise_client_is_unsupported_when_only_public_is_published():
    assert unsupported_values({"subject_type": "pairwise"}, default_document()) == {
        "subject_type": ["pairwise"]
    }


def test_pairwise_client_is_supported_when_published():
    document = changed(metadata={"subject_types_supported": ["public", "pairwise"]})
    assert unsupported_values({"subject_type": "pairwise"}, document) == {}


def test_subject_type_is_supported_without_openid():
    document = changed(metadata={"scopes_supported": ["profile"]})
    assert unsupported_values({"subject_type": "pairwise"}, document) == {}


def test_reordered_response_type_is_supported():
    document = changed(
        metadata={
            "grant_types_supported": ["authorization_code", "implicit"],
            "response_types_supported": ["id_token token"],
        }
    )
    client_metadata = {
        "grant_types": ["implicit"],
        "response_types": ["token id_token"],
    }
    assert "response_types" not in unsupported_values(client_metadata, document)


def test_end_session_endpoint_is_checked_with_openid():
    document = changed(metadata={"issuer": "http://server.test"})
    assert "end_session_endpoint" in errors_of(document)


def test_issuer_parameter_is_published_by_default():
    assert default_document()["metadata"][
        "authorization_response_iss_parameter_supported"
    ]
    metadata = published_metadata(default_document(), "https://server.test", URLS)
    assert metadata["authorization_response_iss_parameter_supported"] is True


def test_issuer_parameter_needs_the_authorization_endpoint():
    document = changed(
        metadata={
            "scopes_supported": ["profile"],
            "grant_types_supported": ["client_credentials"],
            "response_types_supported": [],
        }
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "authorization_response_iss_parameter_supported" not in metadata


def test_issuer_parameter_must_be_a_boolean():
    errors = errors_of(
        changed(metadata={"authorization_response_iss_parameter_supported": "yes"})
    )
    assert "authorization_response_iss_parameter_supported" in errors


def test_inactive_keys_of_the_default_document():
    assert inactive_keys(default_document()) == {"require_request_uri_registration"}


def test_request_uri_registration_is_active_with_request_uri():
    document = default_document()
    document["metadata"]["request_uri_parameter_supported"] = True
    assert inactive_keys(document) == set()


def test_inactive_keys_without_openid():
    document = default_document()
    document["metadata"]["scopes_supported"] = ["profile"]
    inactive = inactive_keys(document)
    assert "id_token_signing_alg_values_supported" in inactive
    assert "id_token_lifetime" in inactive
    assert "end_session_enabled" in inactive
    assert "backchannel_logout_enabled" in inactive


@pytest.mark.parametrize(
    ("section", "key", "value", "inactive"),
    [
        (
            "settings",
            "revocation_enabled",
            False,
            "revocation_endpoint_auth_methods_supported",
        ),
        (
            "metadata",
            "grant_types_supported",
            ["client_credentials"],
            "authorization_response_iss_parameter_supported",
        ),
        ("metadata", "code_challenge_methods_supported", [], "pkce_required"),
        (
            "metadata",
            "grant_types_supported",
            ["authorization_code"],
            "refresh_token_rotation",
        ),
    ],
)
def test_inactive_keys(section, key, value, inactive):
    document = default_document()
    document[section][key] = value
    assert inactive in inactive_keys(document)


def test_assertion_algorithms_are_inactive_without_any_jwt_method():
    document = changed(
        metadata={
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
        }
    )
    assert "token_endpoint_auth_signing_alg_values_supported" in inactive_keys(document)


def test_assertion_algorithms_are_inactive_without_token_jwt_method_and_revocation():
    document = changed(
        metadata={"token_endpoint_auth_methods_supported": ["client_secret_basic"]},
        settings={"revocation_enabled": False},
    )
    assert "token_endpoint_auth_signing_alg_values_supported" in inactive_keys(document)


def test_assertion_algorithms_serve_the_revocation_endpoint():
    document = changed(
        metadata={"token_endpoint_auth_methods_supported": ["client_secret_basic"]}
    )
    assert "token_endpoint_auth_signing_alg_values_supported" not in inactive_keys(
        document
    )
    metadata = published_metadata(document, "https://server.test", URLS)
    assert "revocation_endpoint_auth_signing_alg_values_supported" in metadata
    assert "token_endpoint_auth_signing_alg_values_supported" not in metadata


@pytest.mark.parametrize(
    "mode, token, filled",
    [("open", None, False), ("token", None, True), ("token", "kept", False)],
)
def test_fill_initial_access_token(mode, token, filled):
    settings = {"registration": mode, "initial_access_token": token}
    fill_initial_access_token(settings)
    assert (settings["initial_access_token"] != token) is filled


def test_issuer_is_a_url_with_insecure_transport(app):
    """The test application sets AUTHLIB_INSECURE_TRANSPORT."""
    assert "issuer" in errors_of(changed(metadata={"issuer": "nope"}))
