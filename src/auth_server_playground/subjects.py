"""The subject identifiers of the personas (OIDC Core §8)."""

import base64
import hashlib
from urllib.parse import urlsplit

from .client_metadata import subject_type_of
from .models import SETTINGS_ID
from .models import Settings
from .models import db
from .settings import is_oidc_enabled


def sector_of(metadata):
    """Return the host of sector_identifier_uri, else of the first redirect URI."""
    uris = [metadata.get("sector_identifier_uri"), *metadata.get("redirect_uris", [])]
    uri = next((uri for uri in uris if uri), "")
    return urlsplit(uri).hostname or ""


def pairwise_sub(sector, sub, salt):
    """Per OIDC Core §8.1, hash the sector, the local sub and a salt."""
    digest = hashlib.sha256(f"{sector}{sub}{salt}".encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def subject_for(persona, client):
    """Return the sub of the persona for the client."""
    return client_sub(client, persona.sub)


def client_sub(client, sub):
    """Return the sub that the client gets for the local sub of a persona."""
    if client is None:
        return sub

    document = db.session.get(Settings, SETTINGS_ID).document
    # Pairwise subjects belong to OpenID Connect (OIDC Core §8).
    if not is_oidc_enabled(document):
        return sub

    subject_type = subject_type_of(client.client_metadata, document["metadata"])
    if subject_type != "pairwise":
        return sub

    salt = document["settings"]["pairwise_salt"]
    return pairwise_sub(sector_of(client.client_metadata), sub, salt)
