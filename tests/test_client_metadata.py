from auth_server_playground.client_metadata import client_metadata_errors
from auth_server_playground.client_metadata import grant_type_errors
from auth_server_playground.client_metadata import sector_errors
from auth_server_playground.client_metadata import with_default_types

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
