"""The client metadata rules that Authlib does not apply."""

import json
from urllib.parse import urlsplit

from .outbound import OutboundError
from .outbound import fetch
from .outbound import is_fetchable_url


def subject_type_of(metadata, server_metadata):
    """Return the subject type of the client.

    Per OIDC Registration §2, the server picks the subject type of a client
    without one: pairwise when the server does not list public.
    """
    if subject_type := metadata.get("subject_type"):
        return subject_type

    listed = server_metadata.get("subject_types_supported") or ["public"]
    return "public" if "public" in listed else "pairwise"


def client_metadata_errors(metadata, server_metadata):
    """Return the errors of the client metadata, by metadata key.

    These rules need no network request.
    """
    errors = {}
    # The server fetches these URLs, so a loopback address gets no exception.
    if not all(is_fetchable_url(uri) for uri in metadata.get("request_uris") or []):
        errors["request_uris"] = "request_uris holds https URLs only."

    sector_uri = metadata.get("sector_identifier_uri")
    if sector_uri and not is_fetchable_url(sector_uri):
        errors["sector_identifier_uri"] = "sector_identifier_uri holds an https URL."

    # Per OIDC Core §8.1, the redirect URIs then give the sector.
    pairwise = subject_type_of(metadata, server_metadata) == "pairwise"
    if pairwise and not sector_uri:
        hosts = {urlsplit(uri).hostname for uri in metadata.get("redirect_uris") or []}
        if len(hosts) > 1:
            errors["redirect_uris"] = (
                "A pairwise client without sector_identifier_uri has its redirect "
                "URIs on one host."
            )

    return errors


def sector_errors(metadata, *, allow_private_addresses, previous=None):
    """Fetch sector_identifier_uri, and check that it lists every redirect URI.

    Per OIDC Registration §5. With the stored metadata of the client as
    `previous`, it fetches nothing when the URL and the redirect URIs did not
    change. So a down sector host does not block the other changes.
    """
    uri = metadata.get("sector_identifier_uri")
    if not uri:
        return {}

    # The order of the redirect URIs does not change the sector.
    if (
        previous is not None
        and previous.get("sector_identifier_uri") == uri
        and set(previous.get("redirect_uris") or [])
        == set(metadata.get("redirect_uris") or [])
    ):
        return {}

    try:
        listed = json.loads(fetch(uri, allow_private_addresses=allow_private_addresses))
    except OutboundError as error:
        return {"sector_identifier_uri": str(error)}
    except ValueError:
        return {"sector_identifier_uri": "the response is not JSON"}

    if not isinstance(listed, list) or not all(
        isinstance(item, str) for item in listed
    ):
        return {"sector_identifier_uri": "the response is not a JSON array of strings"}

    if missing := [
        item for item in metadata.get("redirect_uris") or [] if item not in listed
    ]:
        return {
            "sector_identifier_uri": (
                f"the document does not list {', '.join(missing)}"
            )
        }

    return {}
