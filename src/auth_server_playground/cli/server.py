"""The commands of the server configuration."""

from typing import Any

import click

from ..settings import DEFAULT_DOCUMENT
from ..settings import ENDPOINTS
from ..settings import LIST_CHOICES
from ..settings import PKCE_REQUIRED
from ..settings import REGISTRATION_MODES
from ..settings import Document
from ..settings import InvalidDocument
from ..settings import fill_initial_access_token
from ..settings import invalid_scopes
from ..store import current_document
from ..store import renew_initial_access_token
from ..store import reset_document
from ..store import save_document
from .options import Attribute
from .options import RefusedValues
from .options import attribute_options
from .options import confirm
from .options import print_json
from .options import require_values
from .options import with_app
from .options import yes_option

#: The settings that the server generates.
GENERATED_SETTINGS = ("initial_access_token", "pairwise_salt")
CHOICES = {
    **LIST_CHOICES,
    "pkce_required": PKCE_REQUIRED,
    "registration": REGISTRATION_MODES,
}
KINDS = {bool: "boolean", int: "number", list: "list"}

#: The type of the default value gives the type of the option.
SERVER_ATTRIBUTES = [
    Attribute(name, KINDS.get(type(value), "text"), tuple(CHOICES.get(name, ())))
    for section in DEFAULT_DOCUMENT.values()
    for name, value in section.items()
    if name not in GENERATED_SETTINGS
]


def print_document(document: Document) -> None:
    """Print the document, without the salt of the pairwise subjects."""
    settings = {
        key: value
        for key, value in document["settings"].items()
        if key != "pairwise_salt"
    }
    print_json({**document, "settings": settings})


def document_errors(error: InvalidDocument) -> dict[str, str]:
    """Return the errors by option.

    The endpoint URLs are built from the issuer: its own error is enough.
    """
    errors = {
        key: message for key, message in error.errors.items() if key not in ENDPOINTS
    }
    for key in ENDPOINTS:
        if key in error.errors:
            errors.setdefault("issuer", error.errors[key])

    return errors


@click.group("server")
def server_group() -> None:
    """Manage the server configuration."""


@server_group.command()
@with_app
def show() -> None:
    """Print the configuration."""
    print_document(current_document())


@server_group.command("set")
@attribute_options(SERVER_ATTRIBUTES)
@with_app
def set_values(**values: Any) -> None:
    """Change the given values. An empty value clears the attribute."""
    given = require_values(values)
    document = current_document()
    stored_scopes = document["metadata"]["scopes_supported"]
    if bad := invalid_scopes(given.get("scopes_supported", []), stored_scopes):
        raise RefusedValues(
            {"scopes_supported": f"Invalid scopes: {', '.join(bad)}."}, values
        )

    for name, value in given.items():
        section = "metadata" if name in document["metadata"] else "settings"
        document[section][name] = value

    fill_initial_access_token(document["settings"])
    try:
        save_document(document)
    except InvalidDocument as error:
        raise RefusedValues(document_errors(error), values) from error

    print_document(document)


@server_group.command()
@yes_option
@with_app
def reset(yes: bool) -> None:
    """Restore the default configuration."""
    confirm("Restore the default configuration?", yes)
    print_document(reset_document())


@server_group.command("renew-initial-access-token")
@with_app
def renew_token() -> None:
    """Replace the initial access token."""
    print_json({"initial_access_token": renew_initial_access_token()})
