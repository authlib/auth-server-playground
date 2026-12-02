from auth_server_playground.client_metadata import client_metadata_errors
from auth_server_playground.client_metadata import sector_errors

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
