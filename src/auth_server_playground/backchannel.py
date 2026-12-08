"""OpenID Connect Back-Channel Logout 1.0: the logout tokens to the clients."""

import logging
from dataclasses import dataclass

from authlib.oidc.backchannel import BackchannelLogoutSender
from authlib.oidc.backchannel import LogoutDeliveryError
from authlib.oidc.backchannel import LogoutTokenError
from joserfc.jwk import import_key

from .keys import active_key
from .metadata import issuer_for
from .models import Client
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
    def ok(self):
        # Per Back-Channel §2.8, the RP answers 200, or 204 for some frameworks.
        return self.status in (200, 204)


class PlaygroundBackchannelLogoutSender(BackchannelLogoutSender):
    """Send the logout tokens of one session, and keep the results."""

    def __init__(self, client_ids):
        self.client_ids = client_ids
        self.document = current_document()
        self.results = []

    def get_issuer(self):
        return issuer_for(self.document["metadata"]["issuer"])

    def resolve_client_private_key(self, client):
        # The active key only, so that create_logout_token sets its kid.
        # private_key_set() also holds the retired keys.
        alg = self.get_client_algorithm(client)
        key = active_key(alg)
        # The key is missing when the client algorithm is no longer enabled,
        # and its key was deleted.
        if key is None:
            raise LookupError(f"no active signing key for {alg}")

        return import_key(key.jwk)

    def get_logout_sessions(self, sub, sid):
        found = {
            client.client_id: client
            for client in Client.query.filter(Client.client_id.in_(self.client_ids))
        }
        return [
            (found[client_id], sid)
            for client_id in self.client_ids
            if client_id in found
        ]

    def get_client_sub(self, client, sub):
        return client_sub(client, sub)

    def deliver_logout_token(self, client, uri, logout_token):
        result = LogoutResult(name_of(client), uri)
        allow = self.document["settings"]["outbound_private_addresses"]
        try:
            result.status = post_form(
                uri, {"logout_token": logout_token}, allow_private_addresses=allow
            )
        except OutboundError as error:
            result.error = str(error)

        self.record(result)

    def record(self, result):
        level = logging.INFO if result.ok else logging.WARNING
        reason = result.error or f"HTTP {result.status}"
        logger.log(level, "Back-channel logout to %s: %s", result.uri, reason)
        self.results.append(result)


def name_of(client):
    return client.client_name or client.client_id


def notify(persona, sid, client_ids):
    """Send the logout tokens of the session, and return the results."""
    sender = PlaygroundBackchannelLogoutSender(client_ids)
    try:
        sender.send_logout(sub=persona.sub, sid=sid)
    except* (LogoutTokenError, LogoutDeliveryError) as group:
        # Authlib still notifies the other clients. deliver_logout_token
        # records the expected errors, so a delivery error here is unexpected.
        for error in group.exceptions:
            uri = error.client.client_metadata["backchannel_logout_uri"]
            reason = str(error.__cause__)
            sender.record(LogoutResult(name_of(error.client), uri, error=reason))

    return sender.results
