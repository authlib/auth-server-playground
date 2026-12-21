"""The metadata that the server publishes, with the URLs of the request."""

from typing import Any

from flask import request
from flask import url_for

from .settings import Document
from .settings import is_oidc_enabled
from .settings import published_metadata
from .store import current_document


def issuer_for(configured: str | None) -> str:
    """Return the configured issuer, else the URL of the request."""
    return configured or request.url_root.rstrip("/")


def endpoint_urls() -> dict[str, str]:
    return {
        "authorization_endpoint": url_for("oauth.authorize", _external=True),
        "token_endpoint": url_for("oauth.issue_token", _external=True),
        "revocation_endpoint": url_for("oauth.revoke_token", _external=True),
        "registration_endpoint": url_for("oauth.register_client", _external=True),
        "userinfo_endpoint": url_for("oauth.userinfo", _external=True),
        "jwks_uri": url_for("oauth.jwks", _external=True),
        "end_session_endpoint": url_for("oauth.end_session", _external=True),
    }


def current_metadata(document: Document | None = None) -> dict[str, Any]:
    """Return the metadata of the document, with URLs for this request.

    Without a document, use the stored one.
    """
    if document is None:
        document = current_document()

    issuer = issuer_for(document["metadata"]["issuer"])
    return published_metadata(document, issuer, endpoint_urls())


def discovery_urls(document: Document) -> tuple[str, str | None]:
    """Return the metadata URL, and the OpenID Connect discovery URL or None."""
    discovery_url = None
    if is_oidc_enabled(document):
        discovery_url = url_for("oauth.openid_configuration", _external=True)

    return url_for("oauth.server_metadata", _external=True), discovery_url
