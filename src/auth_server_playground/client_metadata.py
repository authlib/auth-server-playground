"""The client metadata rules that Authlib does not apply."""

import json
from urllib.parse import urlsplit

from .outbound import OutboundError
from .outbound import fetch
from .outbound import is_fetchable_url
from .settings import GRANT_TYPES
from .settings import grant_types_of
from .settings import missing_grants_message

#: The response type that a grant type gives, per RFC 7591 §2.1.
GRANT_RESPONSE_TYPES = {"authorization_code": "code", "implicit": "token"}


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


def grant_type_errors(metadata):
    """Return the errors between the grant types and the response types of a client.

    Per OIDC Registration §2, each response type needs its grant types. Per
    RFC 7591 §2.1, the server keeps the client from an inconsistent state:
    authorization_code and implicit each need a response type that uses them.
    """
    grant_types = metadata.get("grant_types") or []
    used = set()
    errors = {}
    for response_type in metadata.get("response_types") or []:
        # An unknown response type has no rule here: Authlib refuses the
        # response types that the server does not list.
        needed = grant_types_of(response_type) or []
        used.update(needed)
        missing = [grant for grant in needed if grant not in grant_types]
        if missing and "response_types" not in errors:
            errors["response_types"] = missing_grants_message(response_type, missing)

    for grant in GRANT_RESPONSE_TYPES:
        if grant in grant_types and grant not in used:
            errors["grant_types"] = f"{grant} needs a response type that uses it."
            break

    return errors


def with_default_types(metadata):
    """Return the metadata with its missing grant types or response types.

    Per RFC 7591 §2, both default to the code flow. A client that sends one of
    them gets the other from it, so that they agree (RFC 7591 §2.1). The values
    that the client sends do not change.
    """
    grant_types = metadata.get("grant_types")
    response_types = metadata.get("response_types")
    if grant_types is None and response_types is None:
        return {
            **metadata,
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        }

    if response_types is None:
        return {
            **metadata,
            "response_types": [
                GRANT_RESPONSE_TYPES[grant]
                for grant in GRANT_RESPONSE_TYPES
                if grant in grant_types
            ],
        }

    if grant_types is None:
        needed = {
            grant
            for response_type in response_types
            for grant in grant_types_of(response_type) or []
        }
        return {**metadata, "grant_types": [g for g in GRANT_TYPES if g in needed]}

    return metadata
