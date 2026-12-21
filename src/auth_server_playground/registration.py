"""Dynamic client registration (RFC 7591) and client configuration (RFC 7592)."""

import hmac
import secrets
from typing import Any

from authlib.oauth2.claims import BaseClaims
from authlib.oauth2.rfc6749.requests import JsonRequest
from authlib.oauth2.rfc7591 import ClientMetadataClaims
from authlib.oauth2.rfc7591 import ClientRegistrationEndpoint
from authlib.oauth2.rfc7591 import InvalidClientMetadataError
from authlib.oauth2.rfc7592 import ClientConfigurationEndpoint
from authlib.oauth2.rfc9101 import ClientMetadataClaims as RequestObjectClaims
from authlib.oidc.backchannel import ClientMetadataClaims as BackchannelClaims
from authlib.oidc.registration import ClientMetadataClaims as OIDCClientMetadataClaims
from authlib.oidc.rpinitiated import ClientMetadataClaims as EndSessionClaims
from flask import request as flask_request
from flask import url_for
from sqlalchemy import select

from .client_keys import client_key_errors
from .client_metadata import client_metadata_errors
from .client_metadata import grant_type_errors
from .client_metadata import is_valid_max_age
from .client_metadata import sector_errors
from .client_metadata import with_default_types
from .metadata import current_metadata
from .models import Client
from .models import db
from .settings import MAX_LIFETIME
from .settings import SECRET_AUTH_METHODS
from .snapshot import UNSUPPORTED_CLIENT_METADATA
from .store import delete_client


class DefaultScopeClaims(ClientMetadataClaims):
    """Give the server scopes to a client registered without scope.

    Per RFC 7591 §2, the server MAY register a client with a default scope.
    Authlib documents this pattern.
    """

    def validate_scope(self) -> None:
        if scopes := self.params.get("scopes_supported"):
            self.setdefault("scope", " ".join(scopes))

        super().validate_scope()


def claims_classes(
    oidc: bool, base: type[BaseClaims] = ClientMetadataClaims
) -> list[type[BaseClaims]]:
    if oidc:
        return [
            base,
            OIDCClientMetadataClaims,
            RequestObjectClaims,
            EndSessionClaims,
            BackchannelClaims,
        ]

    return [base]


def bearer_token(request: JsonRequest) -> str | None:
    """Return the Bearer token of the Authorization header, or None."""
    scheme, _, token = (request.headers.get("Authorization") or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None

    return token


def checked_metadata(
    metadata: dict[str, Any],
    server_metadata: dict[str, Any],
    allow_private_addresses: bool,
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Add the default types, and apply the rules that Authlib does not apply."""
    metadata = with_default_types(metadata)
    if unsupported := [key for key in UNSUPPORTED_CLIENT_METADATA if key in metadata]:
        raise InvalidClientMetadataError(
            f"The server does not support {', '.join(unsupported)}."
        )

    # The same limit as the snapshot import, so that an export imports again.
    # A client sends its whole registration back, so its own value stays accepted.
    max_age = metadata.get("default_max_age")
    stored = (previous or {}).get("default_max_age")
    if max_age not in (None, stored) and not is_valid_max_age(max_age):
        raise InvalidClientMetadataError(
            f"default_max_age is a number of seconds, from 0 to {MAX_LIFETIME}."
        )

    # Authlib checks the value only when the server publishes its list.
    if "userinfo_signed_response_alg" in metadata and not server_metadata.get(
        "userinfo_signing_alg_values_supported"
    ):
        raise InvalidClientMetadataError("The server does not sign UserInfo responses.")

    if errors := {
        **grant_type_errors(metadata),
        **client_key_errors(metadata),
        **client_metadata_errors(metadata, server_metadata),
    }:
        raise InvalidClientMetadataError(" ".join(errors.values()))

    # After the other rules: it makes a request.
    if errors := sector_errors(
        metadata, allow_private_addresses=allow_private_addresses, previous=previous
    ):
        raise InvalidClientMetadataError(
            " ".join(f"sector_identifier_uri: {reason}" for reason in errors.values())
        )

    return metadata


def registration_info(client: Client) -> dict[str, Any]:
    return {
        "registration_client_uri": url_for(
            "oauth.client_configuration", client_id=client.client_id, _external=True
        ),
        "registration_access_token": client.registration_access_token,
    }


class RegistrationEndpoint(ClientRegistrationEndpoint[Client]):
    def __init__(
        self,
        mode: str,
        initial_access_token: str | None,
        oidc: bool,
        allow_private_addresses: bool,
    ) -> None:
        super().__init__(claims_classes=claims_classes(oidc, DefaultScopeClaims))
        self.mode = mode
        self.initial_access_token = initial_access_token
        self.allow_private_addresses = allow_private_addresses

    def authenticate_token(self, request: JsonRequest) -> bool | None:
        if self.mode == "open":
            return True

        token = bearer_token(request)
        if (
            token
            and self.initial_access_token
            and hmac.compare_digest(token.encode(), self.initial_access_token.encode())
        ):
            return True

        return None

    def extract_client_metadata(self, request: JsonRequest) -> dict[str, Any]:
        return checked_metadata(
            super().extract_client_metadata(request),
            self.get_server_metadata(),
            self.allow_private_addresses,
        )

    def generate_client_id(self, request: JsonRequest) -> str:
        return secrets.token_urlsafe(18)

    def generate_client_secret(
        self, request: JsonRequest, client_metadata: dict[str, Any] | None = None
    ) -> str | None:
        method = (client_metadata or {}).get("token_endpoint_auth_method")
        if method not in SECRET_AUTH_METHODS:
            return None

        return secrets.token_urlsafe(36)

    def get_server_metadata(self) -> dict[str, Any]:
        return current_metadata()

    def save_client(
        self,
        client_info: dict[str, Any],
        client_metadata: dict[str, Any],
        request: JsonRequest,
    ) -> Client:
        client = Client(
            client_id=client_info["client_id"],
            client_secret=client_info.get("client_secret", ""),
            client_id_issued_at=client_info["client_id_issued_at"],
            client_secret_expires_at=client_info.get("client_secret_expires_at", 0),
            registration_access_token=secrets.token_urlsafe(32),
        )
        client.set_client_metadata(client_metadata)
        db.session.add(client)
        db.session.commit()
        return client

    def generate_client_registration_info(
        self, client: Client, request: JsonRequest
    ) -> dict[str, Any]:
        return registration_info(client)


class RegistrationToken:
    """The registration access token of a client (RFC 7592 §1)."""

    def __init__(self, client: Client) -> None:
        self.client = client

    def check_client(self, client: Client) -> bool:
        return client.client_id == self.client.client_id


class ConfigurationEndpoint(ClientConfigurationEndpoint[Client]):
    def __init__(self, oidc: bool, allow_private_addresses: bool) -> None:
        super().__init__(claims_classes=claims_classes(oidc))
        self.allow_private_addresses = allow_private_addresses

    def authenticate_token(self, request: JsonRequest) -> RegistrationToken | None:
        token = bearer_token(request)
        if token is None:
            return None

        client = db.session.scalar(
            select(Client).filter_by(registration_access_token=token)
        )
        return RegistrationToken(client) if client else None

    def authenticate_client(self, request: JsonRequest) -> Client | None:
        view_args = flask_request.view_args or {}
        return db.session.scalar(
            select(Client).where(
                Client.client_id == view_args.get("client_id"),
                Client.registration_access_token.is_not(None),
            )
        )

    def revoke_access_token(
        self, token: RegistrationToken, request: JsonRequest
    ) -> None:
        """Per RFC 7592 §2, the server SHOULD revoke the token.

        The playground keeps it: the token belongs to another client, which still exists.
        """

    def check_permission(self, client: Client, request: JsonRequest) -> bool:
        return True

    def extract_client_metadata(self, request: JsonRequest) -> dict[str, Any]:
        return checked_metadata(
            super().extract_client_metadata(request),
            self.get_server_metadata(),
            self.allow_private_addresses,
            # Authlib sets request.client before it reads the metadata.
            previous=request.client.client_metadata,
        )

    def introspect_client(self, client: Client) -> dict[str, Any]:
        info = super().introspect_client(client)
        # The client mixin returns an empty secret for a public client.
        # Per RFC 7591 §3.2.1, client_secret_expires_at goes with the secret.
        if not client.client_secret:
            info.pop("client_secret", None)
            info.pop("client_secret_expires_at", None)

        return info

    def update_client(
        self, client: Client, client_metadata: dict[str, Any], request: JsonRequest
    ) -> Client:
        client.set_client_metadata(client_metadata)
        client.update_secret()
        db.session.commit()
        return client

    def delete_client(self, client: Client, request: JsonRequest) -> None:
        delete_client(client)

    def generate_client_registration_info(
        self, client: Client, request: JsonRequest
    ) -> dict[str, Any]:
        return registration_info(client)

    def get_server_metadata(self) -> dict[str, Any]:
        return current_metadata()
