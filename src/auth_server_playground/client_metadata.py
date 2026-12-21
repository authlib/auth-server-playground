"""The client metadata rules that Authlib does not apply."""

import json
from typing import Any
from urllib.parse import urlsplit

from authlib.common.urls import is_valid_url
from authlib.oauth2.rfc6749 import normalize_response_type
from authlib.oauth2.rfc7591 import ClientMetadataClaims
from authlib.oidc.backchannel import ClientMetadataClaims as BackchannelClaims
from authlib.oidc.registration import ClientMetadataClaims as OIDCClientMetadataClaims
from authlib.oidc.rpinitiated import ClientMetadataClaims as EndSessionClaims
from joserfc.errors import JoseError

from .client_keys import client_key_errors
from .outbound import OutboundError
from .outbound import fetch
from .outbound import is_fetchable_url
from .outbound import is_web_url
from .settings import AUTH_METHODS
from .settings import CLIENT_JWT_ALGORITHMS
from .settings import GRANT_TYPES
from .settings import MAX_LIFETIME
from .settings import REQUEST_OBJECT_ALGORITHMS
from .settings import Document
from .settings import grant_types_of
from .settings import invalid_scopes
from .settings import is_oidc_enabled
from .settings import missing_grants_message

#: The response type that a grant type gives, per RFC 7591 §2.1.
GRANT_RESPONSE_TYPES = {"authorization_code": "code", "implicit": "token"}


def subject_type_of(metadata: dict[str, Any], server_metadata: dict[str, Any]) -> str:
    """Return the subject type of the client.

    Per OIDC Registration §2, the server picks the subject type of a client
    without one: pairwise when the server does not list public.
    """
    if subject_type := metadata.get("subject_type"):
        return subject_type

    listed = server_metadata.get("subject_types_supported") or ["public"]
    return "public" if "public" in listed else "pairwise"


def client_metadata_errors(
    metadata: dict[str, Any], server_metadata: dict[str, Any]
) -> dict[str, str]:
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


def sector_errors(
    metadata: dict[str, Any],
    *,
    allow_private_addresses: bool,
    previous: dict[str, Any] | None = None,
) -> dict[str, str]:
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


def grant_type_errors(metadata: dict[str, Any]) -> dict[str, str]:
    """Return the errors between the grant types and the response types of a client.

    Per OIDC Registration §2, each response type needs its grant types. Per
    RFC 7591 §2.1, the server keeps the client from an inconsistent state:
    authorization_code and implicit each need a response type that uses them.
    """
    grant_types = metadata.get("grant_types") or []
    used: set[str] = set()
    errors: dict[str, str] = {}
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


def with_default_types(metadata: dict[str, Any]) -> dict[str, Any]:
    """Return the metadata with its missing grant types or response types.

    Per RFC 7591 §2, both default to the code flow. A client that sends one of
    them gets the other from it, so that they agree (RFC 7591 §2.1). The values
    that the client sends do not change.
    """
    grant_types = metadata.get("grant_types")
    response_types = metadata.get("response_types")
    if response_types is None:
        if grant_types is None:
            return {
                **metadata,
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
            }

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


def unsigned_id_token_error(metadata: dict[str, Any]) -> bool:
    """Tell whether Authlib refuses the ID token algorithm of the client.

    Per OIDC Registration §2, none only fits a client without ID token from
    the authorization endpoint. Authlib applies this rule at registration.
    """
    claims = OIDCClientMetadataClaims(
        {
            "id_token_signed_response_alg": metadata.get(
                "id_token_signed_response_alg"
            ),
            "response_types": metadata.get("response_types", []),
        },
        {},
    )
    try:
        claims.validate_id_token_signed_response_alg()
    except JoseError:
        return True

    return False


def post_logout_uri_error(metadata: dict[str, Any]) -> bool:
    """Tell whether Authlib refuses the post-logout redirect URIs of the client.

    Per RP-Initiated §3.1, a public client uses https only.
    """
    claims = EndSessionClaims(
        {
            "post_logout_redirect_uris": metadata.get("post_logout_redirect_uris"),
            "token_endpoint_auth_method": metadata.get("token_endpoint_auth_method"),
        },
        {},
    )
    try:
        claims.validate()
    except JoseError:
        return True

    return False


def backchannel_uri_error(metadata: dict[str, Any]) -> bool:
    """Tell whether Authlib refuses the back-channel logout URI of the client.

    Per Back-Channel §2.2, the URI has no fragment, and a public client uses
    https only.
    """
    claims = BackchannelClaims(
        {
            "backchannel_logout_uri": metadata.get("backchannel_logout_uri"),
            "token_endpoint_auth_method": metadata.get("token_endpoint_auth_method"),
        },
        {},
    )
    try:
        claims.validate()
    except JoseError:
        return True

    return False


def normalized_types(response_types: list[str]) -> list[str]:
    """Return the response types with their values sorted, without duplicates.

    Per RFC 6749 §3.1.1, the order of the values does not matter.
    """
    return list(dict.fromkeys(map(normalize_response_type, response_types)))


#: The client metadata that only OpenID Connect uses.
OIDC_CLIENT_METADATA = (
    "id_token_signed_response_alg",
    "userinfo_signed_response_alg",
    "subject_type",
    "sector_identifier_uri",
    "default_max_age",
    "request_object_signing_alg",
    "require_signed_request_object",
    "request_uris",
    "post_logout_redirect_uris",
    "backchannel_logout_uri",
    "backchannel_logout_session_required",
)
URL_METADATA = (
    "client_uri",
    "logo_uri",
    "jwks_uri",
    "tos_uri",
    "policy_uri",
    "sector_identifier_uri",
    "backchannel_logout_uri",
)
REDIRECT_METADATA = ("redirect_uris", "post_logout_redirect_uris")


def is_client_url(value: str) -> bool:
    """Tell whether a client may have the URL.

    Authlib refuses the fragments and the user names at registration and at
    the snapshot import.
    """
    return (
        is_web_url(value)
        and "#" not in value
        and is_valid_url(value, fragments_allowed=False)
    )


def accepted_values(document: Document) -> dict[str, list[str]]:
    """Return the values that a client may have, for each closed metadata."""
    metadata = document["metadata"]
    return {
        "grant_types": GRANT_TYPES,
        "response_types": metadata["response_types_supported"],
        "token_endpoint_auth_method": AUTH_METHODS,
        "token_endpoint_auth_signing_alg": CLIENT_JWT_ALGORITHMS,
        "id_token_signed_response_alg": metadata[
            "id_token_signing_alg_values_supported"
        ],
        "userinfo_signed_response_alg": metadata[
            "userinfo_signing_alg_values_supported"
        ],
        "subject_type": metadata["subject_types_supported"],
        "request_object_signing_alg": REQUEST_OBJECT_ALGORITHMS,
    }


def as_list(value: object) -> list[Any]:
    if value is None:
        return []

    return value if isinstance(value, list) else [value]


def closed_value_errors(
    metadata: dict[str, Any], document: Document, previous: dict[str, Any]
) -> dict[str, str]:
    """Refuse the unknown values, except those the client already has."""
    stored = {
        **previous,
        "response_types": normalized_types(previous.get("response_types") or []),
    }
    errors: dict[str, str] = {}
    for key, accepted in accepted_values(document).items():
        values = as_list(metadata.get(key))
        if key == "response_types":
            values = normalized_types(values)

        known = [*accepted, *as_list(stored.get(key))]
        if all(value in known for value in values):
            continue

        errors[key] = (
            f"Accepted values: {', '.join(accepted)}."
            if accepted
            else "The server supports no value."
        )

    return errors


def is_valid_max_age(value: object) -> bool:
    """Tell whether the value is a number of seconds, of at most MAX_LIFETIME.

    Authlib also accepts decimal numbers, and has no maximum.
    """
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= MAX_LIFETIME
    )


def format_errors(
    metadata: dict[str, Any], document: Document, previous: dict[str, Any]
) -> dict[str, str]:
    """Return the errors of the URLs, the scopes, the keys and the maximum age.

    A value that the client already has is not checked again. Dynamic
    registration accepts more values, such as the URIs of native applications.
    """
    errors = {
        key: "Use an http or https URL, without fragment or user name."
        for key in URL_METADATA
        if metadata.get(key)
        and metadata[key] != previous.get(key)
        and not is_client_url(metadata[key])
    }
    errors.update(
        {
            key: "Use http or https URLs, without fragment or user name."
            for key in REDIRECT_METADATA
            if not all(
                uri in as_list(previous.get(key)) or is_client_url(uri)
                for uri in metadata.get(key) or []
            )
        }
    )

    stored = [
        *document["metadata"]["scopes_supported"],
        *(previous.get("scope") or "").split(),
    ]
    if bad := invalid_scopes((metadata.get("scope") or "").split(), stored):
        errors["scope"] = f"Invalid scopes: {', '.join(bad)}."

    if metadata.get("jwks") is not None:
        keys = {"jwks": metadata["jwks"]}
        # Per RFC 7591 §2, jwks and jwks_uri exclude each other.
        if metadata.get("jwks_uri"):
            keys["jwks_uri"] = metadata["jwks_uri"]

        try:
            ClientMetadataClaims(keys, {}).validate_jwks()
        except JoseError:
            errors["jwks"] = (
                "Use a JSON Web Key Set of public keys, without a key set URL."
            )

    max_age = metadata.get("default_max_age")
    if max_age not in (
        None,
        previous.get("default_max_age"),
    ) and not is_valid_max_age(max_age):
        errors["default_max_age"] = f"A number of seconds, from 0 to {MAX_LIFETIME}."

    return errors


def logout_and_id_token_errors(metadata: dict[str, Any]) -> dict[str, str]:
    """Return the errors of the rules that Authlib applies at registration."""
    errors: dict[str, str] = {}
    if unsigned_id_token_error(metadata):
        errors["id_token_signed_response_alg"] = (
            "none only fits the response types without id_token."
        )

    if post_logout_uri_error(metadata):
        errors["post_logout_redirect_uris"] = (
            "Use valid URLs. A public client needs https URLs."
        )

    if backchannel_uri_error(metadata):
        errors["backchannel_logout_uri"] = (
            "Use a valid URL without fragment. A public client needs an https URL."
        )

    return errors


def client_errors(
    metadata: dict[str, Any], document: Document, previous: dict[str, Any] | None = None
) -> dict[str, str]:
    """Return the errors of a client, by metadata key.

    These rules need no network request: call sector_errors after them. The
    values of `previous`, the stored metadata of the client, stay accepted.
    """
    previous = previous or {}
    oidc = is_oidc_enabled(document)
    if not oidc:
        metadata = {
            key: value
            for key, value in metadata.items()
            if key not in OIDC_CLIENT_METADATA
        }

    rules = [
        closed_value_errors(metadata, document, previous),
        format_errors(metadata, document, previous),
        client_key_errors(metadata),
        grant_type_errors(metadata),
    ]
    if oidc:
        rules.append(client_metadata_errors(metadata, document["metadata"]))
        rules.append(logout_and_id_token_errors(metadata))

    errors: dict[str, str] = {}
    for found in rules:
        for key, message in found.items():
            errors.setdefault(key, message)

    return errors
