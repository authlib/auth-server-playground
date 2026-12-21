"""OpenID Connect Back-Channel Logout 1.0: the logout tokens to the clients."""

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from authlib.oidc.backchannel import BackchannelLogoutError
from authlib.oidc.backchannel import BackchannelLogoutSender
from authlib.oidc.backchannel import LogoutDeliveryError
from authlib.oidc.backchannel import LogoutTokenError
from joserfc.jwk import Key
from sqlalchemy import select

from .keys import signing_key
from .metadata import issuer_for
from .models import Client
from .models import Persona
from .models import db
from .outbound import OutboundError
from .outbound import post_form
from .store import current_document
from .subjects import client_sub

logger = logging.getLogger(__name__)


@dataclass
class LogoutResult:
    """The answer of a client to a logout token."""

    client_name: str
    uri: str
    status: int | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        # Per Back-Channel §2.8, the RP answers 200, or 204 for some frameworks.
        return self.status in (200, 204)


class PlaygroundBackchannelLogoutSender(BackchannelLogoutSender[Client]):
    """Send the logout tokens of one session, and keep the results."""

    def __init__(self, client_ids: Sequence[str]) -> None:
        super().__init__()
        self.client_ids = client_ids
        self.document = current_document()
        self.results: list[LogoutResult] = []

    def get_issuer(self) -> str:
        return issuer_for(self.document["metadata"]["issuer"])

    def resolve_signing_key(self, alg: str) -> Key:
        # Back-Channel §2.6: the logout tokens use the keys of the ID tokens.
        return signing_key(alg)

    def get_logout_sessions(
        self, sub: str | None, sid: str | None
    ) -> list[tuple[Client, str | None]]:
        found = {
            client.client_id: client
            for client in db.session.scalars(
                select(Client).where(Client.client_id.in_(self.client_ids))
            )
        }
        return [
            (found[client_id], sid)
            for client_id in self.client_ids
            if client_id in found
        ]

    def get_client_sub(self, client: Client, sub: str) -> str:
        return client_sub(client, sub)

    def deliver_logout_token(self, client: Client, uri: str, logout_token: str) -> None:
        result = LogoutResult(name_of(client), uri)
        allow = self.document["settings"]["outbound_private_addresses"]
        try:
            result.status = post_form(
                uri, {"logout_token": logout_token}, allow_private_addresses=allow
            )
        except OutboundError as error:
            result.error = str(error)

        self.record(result)

    def record(self, result: LogoutResult) -> None:
        level = logging.INFO if result.ok else logging.WARNING
        reason = result.error or f"HTTP {result.status}"
        logger.log(level, "Back-channel logout to %s: %s", result.uri, reason)
        self.results.append(result)


def name_of(client: Client) -> str:
    return client.client_name or client.client_id


def notify(
    persona: Persona, sid: str | None, client_ids: Sequence[str]
) -> list[LogoutResult]:
    """Send the logout tokens of the session, and return the results."""
    sender = PlaygroundBackchannelLogoutSender(client_ids)
    try:
        sender.send_logout(sub=persona.sub, sid=sid)
    except* (LogoutTokenError, LogoutDeliveryError) as group:
        # Authlib still notifies the other clients. deliver_logout_token
        # records the expected errors, so a delivery error here is unexpected.
        for error in group.exceptions:
            # Authlib raises a flat group.
            assert isinstance(error, BackchannelLogoutError)

            uri = error.client.client_metadata["backchannel_logout_uri"]
            reason = str(error.__cause__)
            sender.record(LogoutResult(name_of(error.client), uri, error=reason))

    return sender.results
