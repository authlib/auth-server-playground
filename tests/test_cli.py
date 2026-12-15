import click
import pytest

from auth_server_playground.cli import main
from auth_server_playground.models import db


def test_run(monkeypatch, tmp_path, invoke):
    calls = {}

    def run(app, **kwargs):
        calls.update(kwargs)
        with app.app_context():
            db.engine.dispose()

    (tmp_path / ".env").write_text("FLASK_RUN_PORT=5001\n")
    monkeypatch.delenv("FLASK_RUN_HOST", raising=False)
    # monkeypatch undoes nothing for an absent variable. Set it first, so that
    # the value of .env is removed after the test.
    monkeypatch.setenv("FLASK_RUN_PORT", "")
    monkeypatch.delenv("FLASK_RUN_PORT")
    monkeypatch.setenv("FLASK_DEBUG", "1")
    monkeypatch.setattr("flask.Flask.run", run)
    assert invoke("run").exit_code == 0
    assert calls == {"host": "127.0.0.1", "port": 5001, "debug": True}


def all_commands(command=main, path=()):
    """Return the path of each command."""
    if not isinstance(command, click.Group):
        return [path]

    return [
        found
        for name, child in command.commands.items()
        for found in all_commands(child, (*path, name))
    ]


def test_without_argument_shows_the_help(invoke):
    result = invoke()
    assert result.exit_code == 2
    assert "Commands:" in result.stderr


@pytest.mark.parametrize("path", all_commands())
def test_help_creates_no_database(invoke, cli_database, path):
    assert invoke(*path, "--help").exit_code == 0
    assert not cli_database.exists()
