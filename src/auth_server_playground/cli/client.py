"""The commands of the clients."""

from collections.abc import Container
from typing import Any

import click
from sqlalchemy import exists
from sqlalchemy import select

from ..client_metadata import OIDC_CLIENT_METADATA
from ..client_metadata import client_errors
from ..client_metadata import normalized_types
from ..client_metadata import sector_errors
from ..client_metadata import with_default_types
from ..models import Client
from ..models import db
from ..models import is_valid_client_id
from ..settings import AUTH_METHODS
from ..settings import CLIENT_JWT_ALGORITHMS
from ..settings import GRANT_TYPES
from ..settings import ID_TOKEN_ALGORITHMS
from ..settings import REQUEST_OBJECT_ALGORITHMS
from ..settings import RESPONSE_TYPES
from ..settings import SUBJECT_TYPES
from ..settings import USERINFO_ALGORITHMS
from ..settings import is_oidc_enabled
from ..snapshot import client_item
from ..store import current_document
from ..store import delete_client
from ..store import delete_dynamic_clients
from ..store import dynamic_clients
from ..store import regenerate_secret
from ..store import save_client
from .options import Attribute
from .options import RefusedValues
from .options import attribute_options
from .options import confirm
from .options import given_values
from .options import print_json
from .options import require_values
from .options import with_app
from .options import yes_option

CLIENT_ATTRIBUTES = [
    Attribute("client_name"),
    Attribute("client_uri"),
    Attribute("logo_uri"),
    Attribute("redirect_uris", "list"),
    Attribute("grant_types", "list", tuple(GRANT_TYPES)),
    Attribute("response_types", "list", tuple(RESPONSE_TYPES)),
    Attribute("scope"),
    Attribute("token_endpoint_auth_method", choices=tuple(AUTH_METHODS)),
    Attribute("token_endpoint_auth_signing_alg", choices=tuple(CLIENT_JWT_ALGORITHMS)),
    Attribute("jwks_uri"),
    Attribute("jwks", "json_file"),
    Attribute("contacts", "list"),
    Attribute("tos_uri"),
    Attribute("policy_uri"),
    Attribute("id_token_signed_response_alg", choices=tuple(ID_TOKEN_ALGORITHMS)),
    Attribute("userinfo_signed_response_alg", choices=tuple(USERINFO_ALGORITHMS)),
    Attribute("subject_type", choices=tuple(SUBJECT_TYPES)),
    Attribute("sector_identifier_uri"),
    Attribute("default_max_age", "number"),
    Attribute("request_object_signing_alg", choices=tuple(REQUEST_OBJECT_ALGORITHMS)),
    Attribute("require_signed_request_object", "boolean"),
    Attribute("request_uris", "list"),
    Attribute("post_logout_redirect_uris", "list"),
    Attribute("backchannel_logout_uri"),
    Attribute("backchannel_logout_session_required", "boolean"),
]
#: The client form stores these lists even when they are empty.
KEPT_LISTS = ("redirect_uris", "contacts", "grant_types", "response_types")


def find_client(client_id: str) -> Client:
    client = db.session.scalar(select(Client).filter_by(client_id=client_id))
    if client is None:
        raise click.ClickException(f"No client {client_id}.")

    return client


def updated_metadata(stored: dict[str, Any], given: dict[str, Any]) -> dict[str, Any]:
    """Return the stored metadata, with the given values."""
    metadata = dict(stored)
    for name, value in given.items():
        # Not a test of truth: 0 is a valid default_max_age.
        if value is None or value is False or (value == [] and name not in KEPT_LISTS):
            metadata.pop(name, None)
        else:
            metadata[name] = value

    if given.get("response_types"):
        metadata["response_types"] = normalized_types(given["response_types"])

    return metadata


def check_client(
    metadata: dict[str, Any],
    given: dict[str, Any],
    options: Container[str],
    previous: dict[str, Any] | None = None,
    errors: dict[str, str] | None = None,
) -> None:
    """Refuse the metadata that the client form refuses."""
    document = current_document()
    errors = dict(errors or {})
    if not is_oidc_enabled(document):
        errors.update(
            {
                name: "Needs OpenID Connect: add openid to the scopes of the server."
                for name in given
                if name in OIDC_CLIENT_METADATA
            }
        )

    errors = {**client_errors(metadata, document, previous), **errors}
    if not errors and is_oidc_enabled(document):
        # After the other rules: it makes a request.
        errors = sector_errors(
            metadata,
            allow_private_addresses=document["settings"]["outbound_private_addresses"],
            previous=previous,
        )

    if errors:
        raise RefusedValues(errors, options)


def client_id_errors(client_id: str | None) -> dict[str, str]:
    if client_id is None:
        return {}

    if not is_valid_client_id(client_id):
        return {"client_id": "Use 1 to 48 letters, digits, and . _ ~ - characters."}

    if db.session.scalar(select(exists().where(Client.client_id == client_id))):
        return {"client_id": "A client already uses this ID."}

    return {}


@click.group("client")
def client_group() -> None:
    """Manage the clients."""


@client_group.command("list")
@with_app
def list_clients() -> None:
    """Print the ID and the name of the clients."""
    print_json(
        [
            {
                "client_id": client.client_id,
                "client_name": client.client_name,
                "dynamic": client.is_dynamic,
            }
            for client in db.session.scalars(select(Client).order_by(Client.id))
        ]
    )


@client_group.command()
@click.argument("client_id", metavar="ID")
@with_app
def show(client_id: str) -> None:
    """Print a client, with its secret."""
    print_json(client_item(find_client(client_id)))


@client_group.command()
@attribute_options([Attribute("client_id"), *CLIENT_ATTRIBUTES])
@with_app
def create(**values: Any) -> None:
    """Create a client.

    The defaults are those of RFC 7591: the code flow, with client_secret_basic.
    """
    given = given_values(values)
    client_id = given.pop("client_id", None)
    metadata = with_default_types(updated_metadata({}, given))
    metadata.setdefault("token_endpoint_auth_method", "client_secret_basic")
    check_client(metadata, given, values, errors=client_id_errors(client_id))
    print_json(client_item(save_client(metadata, client_id=client_id)))


@client_group.command("set")
@click.argument("client_id", metavar="ID")
@attribute_options(CLIENT_ATTRIBUTES)
@with_app
def set_values(client_id: str, **values: Any) -> None:
    """Change the given values. An empty value clears the attribute."""
    given = require_values(values)
    client = find_client(client_id)
    previous = client.client_metadata
    metadata = updated_metadata(previous, given)
    check_client(metadata, given, values, previous)
    print_json(client_item(save_client(metadata, client)))


@client_group.command("regenerate-secret")
@click.argument("client_id", metavar="ID")
@with_app
def new_secret(client_id: str) -> None:
    """Replace the secret of a client."""
    client = find_client(client_id)
    if not client.client_secret:
        raise click.ClickException("This client has no secret.")

    regenerate_secret(client)
    print_json(client_item(client))


@client_group.command()
@click.argument("client_ids", metavar="ID...", nargs=-1, required=True)
@yes_option
@with_app
def delete(client_ids: tuple[str, ...], yes: bool) -> None:
    """Delete clients, with their tokens and consents."""
    clients = [find_client(client_id) for client_id in dict.fromkeys(client_ids)]
    confirm(f"Delete {', '.join(client.client_id for client in clients)}?", yes)
    for client in clients:
        delete_client(client)


@client_group.command("delete-dynamic")
@yes_option
@with_app
def delete_dynamic(yes: bool) -> None:
    """Delete the clients that registered themselves."""
    client_ids = [client.client_id for client in dynamic_clients()]
    if not client_ids:
        click.echo("No dynamic client.", err=True)
        return

    confirm(f"Delete the dynamic clients ({len(client_ids)})?", yes)
    count = delete_dynamic_clients(client_ids)
    click.echo(f"Dynamic clients deleted: {count}.", err=True)
