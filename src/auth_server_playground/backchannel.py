"""OpenID Connect Back-Channel Logout 1.0: the logout tokens to the clients."""

import logging
from dataclasses import dataclass

from authlib.oidc.backchannel import BackchannelLogoutSender
from flask_babel import gettext as _
from joserfc.jwk import import_key

from .keys import active_key
from .metadata import issuer_for
from .models import Client
from .outbound import OutboundError
from .outbound import post_form
from .store import current_document
from .subjects import subject_for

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

    def __init__(self, persona, client_ids):
        self.persona = persona
        self.client_ids = client_ids
        self.document = current_document()
        self.results = []

    def get_issuer(self):
        return issuer_for(self.document["metadata"]["issuer"])

    def resolve_client_private_key(self, client):
        # The active key only, so that create_logout_token sets its kid.
        # private_key_set() also holds the retired keys.
        return import_key(active_key(self.get_client_algorithm(client)).jwk)

    def get_logout_sessions(self, sub, sid):
        found = {
            client.client_id: client
            for client in Client.query.filter(Client.client_id.in_(self.client_ids))
        }
        clients = [
            found[client_id] for client_id in self.client_ids if client_id in found
        ]
        return [(client, sid) for client in clients if self.can_sign(client)]

    def can_sign(self, client):
        """Tell if a key can sign the logout token of the client.

        Authlib signs the tokens outside deliver_logout_token. So a missing
        key would stop the logout of all the clients. The key is missing when
        the client algorithm is no longer enabled, and its key was deleted.
        """
        uri = client.client_metadata.get("backchannel_logout_uri")
        alg = self.get_client_algorithm(client)
        if not uri or active_key(alg) is not None:
            return True

        self.record(
            LogoutResult(
                name_of(client),
                uri,
                error=_("no active signing key for %(alg)s", alg=alg),
            )
        )
        return False

    def get_client_sub(self, client, sub):
        return subject_for(self.persona, client)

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
    sender = PlaygroundBackchannelLogoutSender(persona, client_ids)
    sender.send_logout(sub=persona.sub, sid=sid)
    return sender.results
