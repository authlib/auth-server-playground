"""The auth-server-playground command."""

import os

import click
from dotenv import load_dotenv

from .. import create_app
from .. import env_flag
from .client import client_group
from .key import key_group
from .persona import persona_group
from .server import server_group
from .snapshot import snapshot_group


@click.group()
@click.version_option(package_name="auth-server-playground")
def main() -> None:
    """Run and manage the Auth Server Playground.

    The commands work on the database of the server.
    """
    # Without a path, python-dotenv searches from this file, not from the current directory.
    load_dotenv(".env")


@main.command()
def run() -> None:
    """Run the development server."""
    app = create_app()
    host = os.environ.get("FLASK_RUN_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_RUN_PORT", "3000"))
    debug = env_flag("FLASK_DEBUG")
    app.run(host=host, port=port, debug=debug)


main.add_command(server_group)
main.add_command(key_group)
main.add_command(client_group)
main.add_command(persona_group)
main.add_command(snapshot_group)
