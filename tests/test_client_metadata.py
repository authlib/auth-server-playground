import pytest

from auth_server_playground.client_metadata import client_errors
from auth_server_playground.client_metadata import client_metadata_errors
from auth_server_playground.client_metadata import grant_type_errors
from auth_server_playground.client_metadata import sector_errors
from auth_server_playground.client_metadata import with_default_types
from auth_server_playground.settings import MAX_LIFETIME
from auth_server_playground.settings import default_document

SECTOR_URI = "https://sector.test/uris.json"
TWO_HOSTS = ["https://a.test/cb", "https://b.test/cb"]


def test_reordered_redirect_uris_do_not_fetch_the_sector(outbound_urls):
    previous = {"sector_identifier_uri": SECTOR_URI, "redirect_uris": TWO_HOSTS}
    metadata = {**previous, "redirect_uris": TWO_HOSTS[::-1]}
    assert (
        sector_errors(metadata, allow_private_addresses=True, previous=previous) == {}
    )
    assert outbound_urls.requested == []


def test_pairwise_only_server_checks_the_hosts_of_a_client_without_subject_type():
    errors = client_metadata_errors(
        {"redirect_uris": TWO_HOSTS}, {"subject_types_supported": ["pairwise"]}
    )
    assert set(errors) == {"redirect_uris"}


def test_public_server_does_not_check_the_hosts_of_a_client_without_subject_type():
    errors = client_metadata_errors(
        {"redirect_uris": TWO_HOSTS},
        {"subject_types_supported": ["public", "pairwise"]},
    )
    assert errors == {}


def test_consistent_types():
    metadata = {
        "grant_types": ["authorization_code", "implicit", "refresh_token"],
        "response_types": ["code", "id_token token", "code id_token"],
    }
    assert grant_type_errors(metadata) == {}


def test_response_type_without_its_grant():
    metadata = {"grant_types": ["implicit"], "response_types": ["code id_token"]}
    assert grant_type_errors(metadata) == {
        "response_types": "code id_token needs the authorization_code grant."
    }


def test_response_type_without_both_grants():
    metadata = {"grant_types": ["client_credentials"], "response_types": ["code token"]}
    assert grant_type_errors(metadata)["response_types"] == (
        "code token needs the authorization_code and implicit grants."
    )


def test_grant_without_a_response_type():
    metadata = {
        "grant_types": ["authorization_code", "implicit"],
        "response_types": ["code"],
    }
    assert grant_type_errors(metadata) == {
        "grant_types": "implicit needs a response type that uses it."
    }


def test_hybrid_response_type_uses_implicit():
    metadata = {
        "grant_types": ["authorization_code", "implicit"],
        "response_types": ["code id_token"],
    }
    assert grant_type_errors(metadata) == {}


def test_unknown_response_type_has_no_rule():
    metadata = {"grant_types": ["client_credentials"], "response_types": ["device"]}
    assert grant_type_errors(metadata) == {}


def test_token_grants_have_no_rule():
    metadata = {"grant_types": ["client_credentials", "password", "refresh_token"]}
    assert grant_type_errors(metadata) == {}


def test_reordered_response_type():
    metadata = {"grant_types": ["implicit"], "response_types": ["token id_token"]}
    assert grant_type_errors(metadata) == {}


def test_rfc_7591_defaults():
    assert with_default_types({}) == {
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
    }


def test_response_types_from_the_grants():
    assert (
        with_default_types({"grant_types": ["client_credentials"]})["response_types"]
        == []
    )
    assert with_default_types({"grant_types": ["authorization_code", "implicit"]})[
        "response_types"
    ] == ["code", "token"]


def test_grants_from_the_response_types():
    assert with_default_types({"response_types": ["id_token"]})["grant_types"] == [
        "implicit"
    ]
    assert with_default_types({"response_types": ["code", "code id_token"]})[
        "grant_types"
    ] == ["authorization_code", "implicit"]


def test_empty_grants_give_no_response_type():
    assert with_default_types({"grant_types": []})["response_types"] == []


def test_unknown_response_type_gives_no_grant():
    """Authlib then refuses the unknown response type at registration."""
    assert with_default_types({"response_types": ["unknown"]})["grant_types"] == []


def test_sent_types_do_not_change():
    metadata = {"grant_types": ["implicit"], "response_types": ["code"]}
    assert with_default_types(metadata) == metadata


VALID_CLIENT = {
    "redirect_uris": ["https://client.test/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "client_secret_basic",
}


def test_valid_client_has_no_error():
    assert client_errors(VALID_CLIENT, default_document()) == {}


@pytest.mark.parametrize(
    "key, value",
    [
        ("client_uri", "ftp://client.test/"),
        ("redirect_uris", ["https://client.test/#fragment"]),
        ("redirect_uris", ["nope"]),
        ("scope", 'profile "quoted"'),
        ("grant_types", ["authorization_code", "unknown"]),
        ("response_types", ["code id_token"]),
        ("token_endpoint_auth_method", "unknown"),
        ("jwks", {"keys": "nope"}),
        ("id_token_signed_response_alg", "ES256"),
        ("default_max_age", -1),
        ("default_max_age", MAX_LIFETIME + 1),
        ("default_max_age", "60"),
        ("request_uris", ["http://client.test/request"]),
        ("post_logout_redirect_uris", ["nope"]),
        ("backchannel_logout_uri", "https://client.test/#fragment"),
    ],
)
def test_invalid_client_value(key, value):
    errors = client_errors({**VALID_CLIENT, key: value}, default_document())
    assert key in errors


def test_unsigned_id_token_from_the_authorization_endpoint_is_refused():
    document = default_document()
    document["metadata"]["id_token_signing_alg_values_supported"] = ["RS256", "none"]
    document["metadata"]["response_types_supported"] = ["code", "id_token"]
    metadata = {
        **VALID_CLIENT,
        "grant_types": ["implicit"],
        "response_types": ["id_token"],
        "id_token_signed_response_alg": "none",
    }
    assert "id_token_signed_response_alg" in client_errors(metadata, document)


def test_public_client_needs_https_logout_uris():
    metadata = {
        **VALID_CLIENT,
        "token_endpoint_auth_method": "none",
        "post_logout_redirect_uris": ["http://client.test/"],
        "backchannel_logout_uri": "http://client.test/",
    }
    errors = client_errors(metadata, default_document())
    assert set(errors) == {"post_logout_redirect_uris", "backchannel_logout_uri"}


def test_value_that_the_client_already_has_is_accepted():
    metadata = {**VALID_CLIENT, "subject_type": "pairwise", "scope": 'a"b'}
    document = default_document()
    assert set(client_errors(metadata, document)) == {"subject_type", "scope"}
    assert client_errors(metadata, document, previous=metadata) == {}


def test_list_that_the_server_leaves_empty():
    document = default_document()
    document["metadata"]["userinfo_signing_alg_values_supported"] = []
    metadata = {**VALID_CLIENT, "userinfo_signed_response_alg": "RS256"}
    assert client_errors(metadata, document) == {
        "userinfo_signed_response_alg": "The server supports no value."
    }


def test_openid_connect_rules_need_openid_connect():
    document = default_document()
    document["metadata"]["scopes_supported"] = ["profile"]
    assert client_errors({**VALID_CLIENT, "default_max_age": -1}, document) == {}


def test_keys_and_key_set_url_exclude_each_other(rsa_pool):
    public = {key: rsa_pool[0][key] for key in ("kty", "n", "e")}
    metadata = {**VALID_CLIENT, "jwks": {"keys": [public]}}
    assert client_errors(metadata, default_document()) == {}
    metadata["jwks_uri"] = "https://client.test/jwks.json"
    assert list(client_errors(metadata, default_document())) == ["jwks"]


def test_stored_values_of_a_registered_client_are_accepted():
    """Dynamic registration accepts more values than the form."""
    metadata = {
        **VALID_CLIENT,
        "client_uri": "com.example.app://home",
        "redirect_uris": ["com.example.app://host/callback"],
        "default_max_age": MAX_LIFETIME + 1,
    }
    document = default_document()
    assert set(client_errors(metadata, document)) == {
        "client_uri",
        "redirect_uris",
        "default_max_age",
    }
    assert client_errors(metadata, document, previous=metadata) == {}


def test_stored_response_type_in_another_order_is_accepted():
    previous = {
        **VALID_CLIENT,
        "grant_types": ["authorization_code", "implicit"],
        "response_types": ["id_token code"],
    }
    metadata = {**previous, "response_types": ["code id_token"]}
    assert client_errors(metadata, default_document(), previous) == {}
    assert client_errors(previous, default_document(), metadata) == {}


@pytest.mark.parametrize("key", ["client_uri", "jwks_uri", "backchannel_logout_uri"])
@pytest.mark.parametrize("url", ["https://a.test/#part", "https://user@a.test/"])
def test_url_that_the_snapshot_import_refuses(key, url):
    assert key in client_errors({**VALID_CLIENT, key: url}, default_document())
