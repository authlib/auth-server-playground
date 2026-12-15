"""The commands of the signing keys."""

import click

from ..keys import KeyInUse
from ..keys import all_keys
from ..keys import delete_key
from ..keys import rotate_key
from ..models import SigningKey
from ..models import db
from ..settings import signing_algorithms
from ..store import current_document
from .options import confirm
from .options import print_json
from .options import with_app
from .options import yes_option


def key_item(key):
    """Return the public values of the key."""
    return {
        "kid": key.kid,
        "alg": key.alg,
        "created_at": key.created_at,
        "active": key.active,
    }


@click.group("key")
def key_group():
    """Manage the signing keys."""


@key_group.command("list")
@with_app
def list_keys():
    """Print the keys, without their private part."""
    print_json([key_item(key) for key in all_keys()])


@key_group.command()
@click.argument("algorithms", metavar="[ALG]...", nargs=-1)
@with_app
def rotate(algorithms):
    """Add a new active key for each ALG, or for each enabled algorithm."""
    enabled = signing_algorithms(current_document())
    if unknown := [alg for alg in algorithms if alg not in enabled]:
        raise click.UsageError(
            f"Not enabled: {', '.join(unknown)}. Enabled: {', '.join(enabled)}."
        )

    algorithms = dict.fromkeys(algorithms or enabled)
    print_json([key_item(rotate_key(alg)) for alg in algorithms])


@key_group.command()
@click.argument("kid")
@yes_option
@with_app
def delete(kid, yes):
    """Delete an inactive key."""
    key = db.session.get(SigningKey, kid)
    if key is None:
        raise click.ClickException(f"No key {kid}.")

    confirm(f"Delete the key {kid}?", yes)
    try:
        delete_key(key, signing_algorithms(current_document()))
    except KeyInUse as error:
        raise click.ClickException("This key is active. Rotate it first.") from error
