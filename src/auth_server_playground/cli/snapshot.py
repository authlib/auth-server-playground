"""The commands of the snapshots."""

import json
import os

import click

from ..snapshot import export_snapshot
from ..snapshot import import_snapshot
from .options import confirm
from .options import json_text
from .options import with_app
from .options import yes_option


def open_private(path: str, flags: int) -> int:
    """Open a file that only its owner can read, if the file is new."""
    return os.open(path, flags, 0o600)


@click.group("snapshot")
def snapshot_group() -> None:
    """Export and import the whole state of the server."""


@snapshot_group.command("export")
@click.argument("path", metavar="[FILE]", default="-")
@with_app
def export_file(path: str) -> None:
    """Write a snapshot to FILE, or to the standard output.

    It holds the client secrets and the private keys: keep it private.
    """
    content = json_text(export_snapshot())
    if path == "-":
        click.echo(content)
        return

    try:
        with open(path, "w", encoding="utf-8", opener=open_private) as file:
            file.write(f"{content}\n")
    except OSError as error:
        raise click.ClickException(str(error)) from error


@snapshot_group.command("import")
@click.argument("path", metavar="FILE")
@yes_option
@with_app
def import_file(path: str, yes: bool) -> None:
    """Replace everything with the snapshot of FILE. - is the standard input."""
    if path == "-" and not yes:
        raise click.ClickException("Give --yes to import the standard input.")

    confirm("Replace the configuration, the personas, the clients and the keys?", yes)
    try:
        with click.open_file(path, encoding="utf-8") as file:
            import_snapshot(json.load(file))
    # SnapshotError, and the JSON and decoding errors, are ValueErrors.
    except (OSError, ValueError, RecursionError) as error:
        raise click.ClickException(
            f"This snapshot cannot be imported: {error}"
        ) from error
