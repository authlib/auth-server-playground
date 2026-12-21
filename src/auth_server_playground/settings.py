"""The configuration document of the server.

This module does not touch the database. ``store.py`` reads and writes the
document.
"""

import copy
import json
import re
import secrets
from collections.abc import Collection
from collections.abc import Iterable
from typing import Any
from typing import TypeAlias

from authlib.oauth2.rfc6749 import normalize_response_type
from authlib.oauth2.rfc8414 import AuthorizationServerMetadata
from authlib.oauth2.rfc9207 import AuthorizationServerMetadata as IssuerMetadata
from authlib.oidc.backchannel import OpenIDProviderMetadata as BackchannelMetadata
from authlib.oidc.core import UserInfo
from authlib.oidc.discovery import OpenIDProviderMetadata
from authlib.oidc.rpinitiated import OpenIDProviderMetadata as EndSessionMetadata

from .outbound import is_web_url

#: The configuration document: server metadata and settings, as stored in JSON.
Document: TypeAlias = dict[str, Any]

GRANT_TYPES = [
    "authorization_code",
    "implicit",
    "password",
    "client_credentials",
    "refresh_token",
]
#: The grant types that each response type needs, per OIDC Registration §2
#: and RFC 7591 §2.1. The keys are normalized: their values are sorted.
RESPONSE_TYPES = {
    "code": ["authorization_code"],
    "token": ["implicit"],
    "id_token": ["implicit"],
    "id_token token": ["implicit"],
    "code id_token": ["authorization_code", "implicit"],
    "code token": ["authorization_code", "implicit"],
    "code id_token token": ["authorization_code", "implicit"],
}
RESPONSE_MODES = ["query", "fragment", "form_post"]
AUTH_METHODS = [
    "client_secret_basic",
    "client_secret_post",
    "none",
    "private_key_jwt",
    "client_secret_jwt",
]
PKCE_METHODS = ["S256", "plain"]
PKCE_REQUIRED = ["all", "public"]
#: The asymmetric signing algorithms. RFC 9864 deprecates EdDSA for Ed25519.
ASYMMETRIC_ALGORITHMS = ["RS256", "PS256", "ES256", "Ed25519"]
ID_TOKEN_ALGORITHMS = ["none", *ASYMMETRIC_ALGORITHMS]
USERINFO_ALGORITHMS = ASYMMETRIC_ALGORITHMS
#: The algorithms that use the client secret as key.
HMAC_ALGORITHMS = ["HS256"]
#: The algorithms of the JWTs that clients sign: assertions and request objects.
CLIENT_JWT_ALGORITHMS = [*ASYMMETRIC_ALGORITHMS, *HMAC_ALGORITHMS]
REQUEST_OBJECT_ALGORITHMS = ["none", *CLIENT_JWT_ALGORITHMS]

REGISTRATION_MODES = ["disabled", "open", "token"]
SUBJECT_TYPES = ["public", "pairwise"]

#: The issuer used to validate a document whose issuer comes from requests.
DEFAULT_ISSUER = "http://localhost"

ENDPOINTS = [
    "authorization_endpoint",
    "token_endpoint",
    "revocation_endpoint",
    "registration_endpoint",
    "userinfo_endpoint",
    "jwks_uri",
    "end_session_endpoint",
]

#: The interface languages, published as ui_locales_supported.
UI_LOCALES = ["en", "fr"]
PROMPT_VALUES = ["none", "login", "consent", "select_account"]

#: The stored metadata that only OpenID Connect publishes.
OIDC_METADATA = (
    "id_token_signing_alg_values_supported",
    "subject_types_supported",
    "userinfo_signing_alg_values_supported",
    "request_object_signing_alg_values_supported",
    "require_signed_request_object",
    "prompt_values_supported",
    "ui_locales_supported",
    "claims_parameter_supported",
    "request_parameter_supported",
    "request_uri_parameter_supported",
    "require_request_uri_registration",
)
#: The settings that only OpenID Connect uses.
OIDC_SETTINGS = (
    "id_token_lifetime",
    "end_session_enabled",
    "backchannel_logout_enabled",
)

#: The client authentication methods that sign a JWT.
JWT_AUTH_METHODS = {
    "private_key_jwt": ASYMMETRIC_ALGORITHMS,
    "client_secret_jwt": HMAC_ALGORITHMS,
}
#: The client authentication methods that need a client secret.
SECRET_AUTH_METHODS = ["client_secret_basic", "client_secret_post", "client_secret_jwt"]

#: The longest token lifetime, so that expiration dates fit in the database.
MAX_LIFETIME = 365 * 24 * 3600

# Defaults per RFC 9700.
DEFAULT_DOCUMENT: Document = {
    "metadata": {
        "issuer": None,
        "scopes_supported": ["openid", "profile", "email", "address", "phone"],
        "response_types_supported": ["code"],
        "response_modes_supported": list(RESPONSE_MODES),
        "authorization_response_iss_parameter_supported": True,
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "client_credentials",
        ],
        "token_endpoint_auth_methods_supported": list(AUTH_METHODS),
        "token_endpoint_auth_signing_alg_values_supported": list(CLIENT_JWT_ALGORITHMS),
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "subject_types_supported": ["public"],
        "userinfo_signing_alg_values_supported": ["RS256"],
        "request_object_signing_alg_values_supported": list(REQUEST_OBJECT_ALGORITHMS),
        "require_signed_request_object": False,
        "prompt_values_supported": list(PROMPT_VALUES),
        "ui_locales_supported": list(UI_LOCALES),
        "claims_parameter_supported": True,
        "request_parameter_supported": True,
        "request_uri_parameter_supported": False,
        "require_request_uri_registration": True,
        "revocation_endpoint_auth_methods_supported": list(AUTH_METHODS),
    },
    "settings": {
        "pkce_required": "all",
        "revocation_enabled": True,
        "end_session_enabled": True,
        "backchannel_logout_enabled": True,
        "access_token_lifetime": 3600,
        "refresh_token_lifetime": 14 * 24 * 3600,
        "refresh_token_rotation": True,
        "id_token_lifetime": 3600,
        "registration": "open",
        "initial_access_token": None,
        "outbound_private_addresses": False,
        "pairwise_salt": None,
    },
}

LIST_CHOICES = {
    "grant_types_supported": GRANT_TYPES,
    "response_types_supported": list(RESPONSE_TYPES),
    "response_modes_supported": RESPONSE_MODES,
    "token_endpoint_auth_methods_supported": AUTH_METHODS,
    "token_endpoint_auth_signing_alg_values_supported": CLIENT_JWT_ALGORITHMS,
    "code_challenge_methods_supported": PKCE_METHODS,
    "id_token_signing_alg_values_supported": ID_TOKEN_ALGORITHMS,
    "subject_types_supported": SUBJECT_TYPES,
    "userinfo_signing_alg_values_supported": USERINFO_ALGORITHMS,
    "request_object_signing_alg_values_supported": REQUEST_OBJECT_ALGORITHMS,
    "prompt_values_supported": PROMPT_VALUES,
    "ui_locales_supported": UI_LOCALES,
    "revocation_endpoint_auth_methods_supported": AUTH_METHODS,
}


#: The syntax of a scope-token (RFC 6749 §3.3).
SCOPE_TOKEN_PATTERN = re.compile(r"[\x21\x23-\x5B\x5D-\x7E]+")


def load_json(text: str | bytes) -> Any:
    """Read JSON. Raise ValueError for NaN and Infinity (RFC 8259 §6)."""
    data = json.loads(text)
    json.dumps(data, allow_nan=False)
    return data


def invalid_scopes(scopes: Iterable[str], stored: Collection[str] = ()) -> list[str]:
    """Return the scopes with a wrong syntax, except the stored ones."""
    return [
        scope
        for scope in scopes
        if scope not in stored and not SCOPE_TOKEN_PATTERN.fullmatch(scope)
    ]


class InvalidDocument(ValueError):
    """The configuration document is not valid."""

    def __init__(self, errors: dict[str, str]) -> None:
        super().__init__("; ".join(f"{key}: {msg}" for key, msg in errors.items()))
        self.errors = errors


def default_document() -> Document:
    """Return the default document, with a new pairwise salt."""
    document = copy.deepcopy(DEFAULT_DOCUMENT)
    document["settings"]["pairwise_salt"] = secrets.token_urlsafe(32)
    return document


def fill_initial_access_token(settings: dict[str, Any]) -> None:
    """Give an initial access token to the token mode, if it has none."""
    if settings["registration"] == "token" and not settings["initial_access_token"]:
        settings["initial_access_token"] = secrets.token_urlsafe(32)


def grant_types_of(response_type: str) -> list[str] | None:
    """Return the grant types that a response type needs, or None if it is unknown."""
    return RESPONSE_TYPES.get(normalize_response_type(response_type))


def default_response_mode(response_type: str) -> str:
    """Return the response mode of a response type without response_mode.

    Per RFC 6749 §4.1.2 and §4.2.2, and OIDC Core §3.2.2.5 and §3.3.2.5.
    """
    return "query" if response_type == "code" else "fragment"


def missing_grants_message(response_type: str, missing: list[str]) -> str:
    """Return the error of a response type without some of its grant types."""
    noun = "grants" if len(missing) > 1 else "grant"
    return f"{response_type} needs the {' and '.join(missing)} {noun}."


def signing_algorithms(document: Document) -> list[str]:
    """Return the algorithms that need a server key: ID tokens and UserInfo responses."""
    metadata = document["metadata"]
    used = {
        *metadata["id_token_signing_alg_values_supported"],
        *metadata["userinfo_signing_alg_values_supported"],
    }
    return [alg for alg in ASYMMETRIC_ALGORITHMS if alg in used]


def is_oidc_enabled(document: Document) -> bool:
    return "openid" in document["metadata"]["scopes_supported"]


def is_end_session_enabled(document: Document) -> bool:
    """Tell whether the server has an RP-Initiated Logout endpoint."""
    return is_oidc_enabled(document) and document["settings"]["end_session_enabled"]


def is_backchannel_logout_enabled(document: Document) -> bool:
    """Tell whether the server notifies the clients when a session ends."""
    return (
        is_oidc_enabled(document) and document["settings"]["backchannel_logout_enabled"]
    )


def claims_supported(scopes: Iterable[str]) -> list[str]:
    """Return the claims that the scopes give (OIDC Core §5.4)."""
    claims = ["sub", "iss", "auth_time", "acr"]
    for scope in scopes:
        claims.extend(
            claim
            for claim in UserInfo.SCOPES_CLAIMS_MAPPING.get(scope, [])
            if claim not in claims
        )

    return claims


def inactive_keys(document: Document) -> set[str]:
    """Return the metadata and settings keys that have no effect in the document."""
    metadata = document["metadata"]
    settings = document["settings"]
    grant_types = set(metadata["grant_types_supported"])
    inactive: set[str] = set()
    if not is_oidc_enabled(document):
        inactive.update(OIDC_METADATA, OIDC_SETTINGS)

    jwt_methods = set(JWT_AUTH_METHODS)
    methods = set(metadata["token_endpoint_auth_methods_supported"])
    if settings["revocation_enabled"]:
        methods |= set(metadata["revocation_endpoint_auth_methods_supported"])

    if not methods & jwt_methods:
        inactive.add("token_endpoint_auth_signing_alg_values_supported")

    if not settings["revocation_enabled"]:
        inactive.add("revocation_endpoint_auth_methods_supported")

    if not metadata["request_uri_parameter_supported"]:
        inactive.add("require_request_uri_registration")

    if not grant_types & {"authorization_code", "implicit"}:
        inactive.add("authorization_response_iss_parameter_supported")

    if not metadata["code_challenge_methods_supported"]:
        inactive.add("pkce_required")

    if "refresh_token" not in grant_types:
        inactive.add("refresh_token_rotation")

    return inactive


def published_metadata(
    document: Document, issuer: str, endpoint_urls: dict[str, str]
) -> dict[str, Any]:
    """Return the metadata that the server publishes."""
    stored = document["metadata"]
    settings = document["settings"]
    oidc = is_oidc_enabled(document)
    grant_types = set(stored["grant_types_supported"])
    # The issuer and the endpoints first, as in the examples of RFC 8414.
    metadata: dict[str, Any] = {"issuer": stored["issuer"] or issuer}
    if grant_types & {"authorization_code", "implicit"}:
        metadata["authorization_endpoint"] = endpoint_urls["authorization_endpoint"]

    if grant_types - {"implicit"}:
        metadata["token_endpoint"] = endpoint_urls["token_endpoint"]

    if settings["revocation_enabled"]:
        metadata["revocation_endpoint"] = endpoint_urls["revocation_endpoint"]

    if settings["registration"] != "disabled":
        metadata["registration_endpoint"] = endpoint_urls["registration_endpoint"]

    if oidc:
        metadata["userinfo_endpoint"] = endpoint_urls["userinfo_endpoint"]
        metadata["jwks_uri"] = endpoint_urls["jwks_uri"]
        if is_end_session_enabled(document):
            metadata["end_session_endpoint"] = endpoint_urls["end_session_endpoint"]

        if is_backchannel_logout_enabled(document):
            metadata["backchannel_logout_supported"] = True
            metadata["backchannel_logout_session_supported"] = True

    hidden = inactive_keys(document)
    # Per RFC 8414 §2, this key describes the token endpoint only.
    token_methods = set(stored["token_endpoint_auth_methods_supported"])
    if not token_methods & set(JWT_AUTH_METHODS):
        hidden.add("token_endpoint_auth_signing_alg_values_supported")

    # RFC 8414 §2 marks response_types_supported as REQUIRED, even when empty.
    metadata.update(
        {
            key: value
            for key, value in stored.items()
            if key != "issuer"
            and key not in hidden
            and (key == "response_types_supported" or value != [])
        }
    )
    revocation_methods = set(stored["revocation_endpoint_auth_methods_supported"])
    # Per RFC 8414 §2, required when a JWT method is listed.
    if settings["revocation_enabled"] and revocation_methods & set(JWT_AUTH_METHODS):
        metadata["revocation_endpoint_auth_signing_alg_values_supported"] = stored[
            "token_endpoint_auth_signing_alg_values_supported"
        ]

    if oidc:
        metadata.update(
            {
                "claims_supported": claims_supported(stored["scopes_supported"]),
            }
        )

    return metadata


def validate_document(document: Any) -> None:
    """Raise InvalidDocument if the document is not valid."""
    try:
        metadata = document["metadata"]
        settings = document["settings"]
    except (KeyError, TypeError):
        metadata = settings = None

    if not isinstance(metadata, dict) or not isinstance(settings, dict):
        raise InvalidDocument(
            {"document": "The document needs metadata and settings objects."}
        )

    errors = {**_metadata_errors(metadata), **_settings_errors(settings)}
    if errors:
        raise InvalidDocument(errors)

    grant_types = metadata["grant_types_supported"]
    for response_type in metadata["response_types_supported"]:
        missing = [
            grant for grant in RESPONSE_TYPES[response_type] if grant not in grant_types
        ]
        if missing:
            raise InvalidDocument(
                {
                    "response_types_supported": missing_grants_message(
                        response_type, missing
                    )
                }
            )

        # Authlib serves the id_token and hybrid types with its OpenID Connect grants.
        if response_type not in ("code", "token") and not is_oidc_enabled(document):
            raise InvalidDocument(
                {"response_types_supported": f"{response_type} needs OpenID Connect."}
            )

        # Authlib always accepts the default response mode of a grant.
        mode = default_response_mode(response_type)
        if mode not in metadata["response_modes_supported"]:
            raise InvalidDocument(
                {
                    "response_modes_supported": (
                        f"{response_type} answers with {mode} by default."
                    )
                }
            )

    # Per RFC 8414 §2, an omitted list would mean client_secret_basic.
    token_grants = set(metadata["grant_types_supported"]) - {"implicit"}
    if token_grants and not metadata["token_endpoint_auth_methods_supported"]:
        raise InvalidDocument(
            {
                "token_endpoint_auth_methods_supported": (
                    "The token endpoint needs at least one method."
                )
            }
        )

    # Per RFC 8414 §2, an omitted list would mean client_secret_basic.
    if (
        document["settings"]["revocation_enabled"]
        and not metadata["revocation_endpoint_auth_methods_supported"]
    ):
        raise InvalidDocument(
            {
                "revocation_endpoint_auth_methods_supported": (
                    "The revocation endpoint needs at least one method."
                )
            }
        )

    methods = set(metadata["token_endpoint_auth_methods_supported"])
    if document["settings"]["revocation_enabled"]:
        methods |= set(metadata["revocation_endpoint_auth_methods_supported"])

    signing_algorithms = set(
        metadata["token_endpoint_auth_signing_alg_values_supported"]
    )
    for method, message in (
        ("private_key_jwt", "private_key_jwt needs an asymmetric algorithm."),
        ("client_secret_jwt", "client_secret_jwt needs an HMAC algorithm."),
    ):
        if method in methods and not signing_algorithms & set(JWT_AUTH_METHODS[method]):
            raise InvalidDocument(
                {"token_endpoint_auth_signing_alg_values_supported": message}
            )

    if metadata["require_signed_request_object"]:
        if not metadata["request_parameter_supported"]:
            raise InvalidDocument(
                {
                    "require_signed_request_object": (
                        "Signed request objects need the request parameter."
                    )
                }
            )

        if not set(metadata["request_object_signing_alg_values_supported"]) - {"none"}:
            raise InvalidDocument(
                {
                    "require_signed_request_object": (
                        "Signed request objects need an algorithm other than none."
                    )
                }
            )

    # Only confidential clients use this grant (RFC 6749 §4.4).
    confidential_methods = set(metadata["token_endpoint_auth_methods_supported"]) - {
        "none"
    }
    if "client_credentials" in metadata["grant_types_supported"] and not (
        confidential_methods
    ):
        raise InvalidDocument(
            {
                "token_endpoint_auth_methods_supported": (
                    "The client_credentials grant needs a method for confidential clients."
                )
            }
        )

    if is_oidc_enabled(document) and (
        "authorization_code" not in metadata["grant_types_supported"]
    ):
        raise InvalidDocument(
            {
                "grant_types_supported": (
                    "OpenID Connect needs the authorization_code grant."
                )
            }
        )

    errors = _metadata_model_errors(document)
    if errors:
        raise InvalidDocument(errors)


def _metadata_errors(metadata: dict[str, Any]) -> dict[str, str]:
    errors = {
        key: "Unknown key."
        for key in metadata
        if key not in DEFAULT_DOCUMENT["metadata"]
    }
    errors.update(
        {
            key: "Missing key."
            for key in DEFAULT_DOCUMENT["metadata"]
            if key not in metadata
        }
    )

    for key, choices in LIST_CHOICES.items():
        value = metadata.get(key)
        if not isinstance(value, list) or not all(item in choices for item in value):
            errors[key] = f"A list of values among {choices}."

    # Per OIDC Discovery §3, the list is required.
    if metadata.get("subject_types_supported") == []:
        errors["subject_types_supported"] = "At least one subject type."

    scopes = metadata.get("scopes_supported")
    if not isinstance(scopes, list) or not all(
        isinstance(scope, str) and scope and " " not in scope for scope in scopes
    ):
        errors["scopes_supported"] = "A list of scopes without spaces."

    issuer = metadata.get("issuer")
    if issuer is not None and not (isinstance(issuer, str) and is_web_url(issuer)):
        errors["issuer"] = "An http or https URL, or null."

    for key in (
        "require_signed_request_object",
        "claims_parameter_supported",
        "request_parameter_supported",
        "request_uri_parameter_supported",
        "require_request_uri_registration",
        "authorization_response_iss_parameter_supported",
    ):
        if not isinstance(metadata.get(key), bool):
            errors[key] = "true or false."

    return errors


def _settings_errors(settings: dict[str, Any]) -> dict[str, str]:
    errors = {
        key: "Unknown key."
        for key in settings
        if key not in DEFAULT_DOCUMENT["settings"]
    }
    errors.update(
        {
            key: "Missing key."
            for key in DEFAULT_DOCUMENT["settings"]
            if key not in settings
        }
    )

    if settings.get("pkce_required") not in PKCE_REQUIRED:
        errors["pkce_required"] = f"One of {PKCE_REQUIRED}."

    for key in (
        "revocation_enabled",
        "end_session_enabled",
        "backchannel_logout_enabled",
        "refresh_token_rotation",
        "outbound_private_addresses",
    ):
        if not isinstance(settings.get(key), bool):
            errors[key] = "true or false."

    for key in ("access_token_lifetime", "refresh_token_lifetime", "id_token_lifetime"):
        lifetime = settings.get(key)
        if (
            isinstance(lifetime, bool)
            or not isinstance(lifetime, int)
            or not 1 <= lifetime <= MAX_LIFETIME
        ):
            errors[key] = f"A number of seconds, from 1 to {MAX_LIFETIME}."

    if settings.get("registration") not in REGISTRATION_MODES:
        errors["registration"] = f"One of {REGISTRATION_MODES}."

    token = settings.get("initial_access_token")
    if token is not None and not isinstance(token, str):
        errors["initial_access_token"] = "A string, or null."
    elif settings.get("registration") == "token" and not token:
        errors["initial_access_token"] = "The token mode needs a token."

    salt = settings.get("pairwise_salt")
    if not isinstance(salt, str) or not salt:
        errors["pairwise_salt"] = "A non-empty string."

    return errors


def _metadata_model_errors(document: Document) -> dict[str, str]:
    """Check the published metadata with Authlib, one key at a time.

    With OpenID Connect, OpenIDProviderMetadata also checks that RS256 is
    an ID token signing algorithm (OIDC Discovery §3).
    """
    base = document["metadata"]["issuer"] or DEFAULT_ISSUER
    urls = {key: f"{base}/{key}" for key in ENDPOINTS}
    oidc = is_oidc_enabled(document)
    model = OpenIDProviderMetadata if oidc else AuthorizationServerMetadata
    published = published_metadata(document, base, urls)
    # RP-Initiated Logout and Back-Channel Logout have their own metadata classes.
    checks = [
        (model(published), model.REGISTRY_KEYS),
        (IssuerMetadata(published), IssuerMetadata.REGISTRY_KEYS),
    ]
    if oidc:
        checks.append((EndSessionMetadata(published), EndSessionMetadata.REGISTRY_KEYS))
        checks.append(
            (BackchannelMetadata(published), BackchannelMetadata.REGISTRY_KEYS)
        )

    errors: dict[str, str] = {}
    for metadata, keys in checks:
        for key in keys:
            try:
                getattr(metadata, f"validate_{key}")()
            except ValueError as error:
                errors[key] = str(error)

    return errors


def unsupported_values(
    client_metadata: dict[str, Any], document: Document
) -> dict[str, list[str]]:
    """Return the values of a client that the server does not support.

    The result maps a client metadata key to its unsupported values. Keys
    without unsupported values are left out.
    """
    metadata = document["metadata"]
    method = client_metadata.get("token_endpoint_auth_method", "client_secret_basic")
    scopes = (client_metadata.get("scope") or "").split()
    alg = client_metadata.get("id_token_signed_response_alg")
    auth_alg = client_metadata.get("token_endpoint_auth_signing_alg")
    userinfo_alg = client_metadata.get("userinfo_signed_response_alg")
    request_alg = client_metadata.get("request_object_signing_alg")
    subject_type = client_metadata.get("subject_type")
    result = {
        "grant_types": [
            grant
            for grant in client_metadata.get("grant_types", [])
            if grant not in metadata["grant_types_supported"]
        ],
        "response_types": [
            response_type
            for response_type in client_metadata.get("response_types", [])
            if normalize_response_type(response_type)
            not in {
                normalize_response_type(value)
                for value in metadata["response_types_supported"]
            }
        ],
        "token_endpoint_auth_method": (
            []
            if method in metadata["token_endpoint_auth_methods_supported"]
            else [method]
        ),
        "scope": [
            scope
            for scope in scopes
            if metadata["scopes_supported"]
            and scope not in metadata["scopes_supported"]
        ],
        "id_token_signed_response_alg": (
            [alg]
            if alg
            and is_oidc_enabled(document)
            and alg not in metadata["id_token_signing_alg_values_supported"]
            else []
        ),
        "userinfo_signed_response_alg": (
            [userinfo_alg]
            if userinfo_alg
            and is_oidc_enabled(document)
            and userinfo_alg not in metadata["userinfo_signing_alg_values_supported"]
            else []
        ),
        "subject_type": (
            [subject_type]
            if subject_type
            and is_oidc_enabled(document)
            and subject_type not in metadata["subject_types_supported"]
            else []
        ),
        "token_endpoint_auth_signing_alg": (
            [auth_alg]
            if auth_alg
            and auth_alg
            not in metadata["token_endpoint_auth_signing_alg_values_supported"]
            else []
        ),
        "request_object_signing_alg": (
            [request_alg]
            if request_alg
            and is_oidc_enabled(document)
            and request_alg
            not in metadata["request_object_signing_alg_values_supported"]
            else []
        ),
    }
    return {key: values for key, values in result.items() if values}
