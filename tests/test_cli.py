import click
import pytest
from wtforms import ButtonField
from wtforms import SubmitField
from wtforms.csrf.core import CSRFTokenField

from auth_server_playground.cli import main
from auth_server_playground.forms import ClientForm
from auth_server_playground.forms import PersonaForm
from auth_server_playground.forms import ServerForm
from auth_server_playground.models import db
from auth_server_playground.store import current_document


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


@pytest.mark.parametrize(
    "make_form, path",
    [
        (ServerForm, ("server", "set")),
        (lambda: ClientForm(current_document()), ("client", "create")),
        (PersonaForm, ("persona", "create")),
    ],
)
def test_each_form_field_has_an_option(app, make_form, path):
    """A new field of the web interface needs its option."""
    command = main
    for name in path:
        command = command.commands[name]

    options = {parameter.name for parameter in command.params}
    with app.test_request_context():
        fields = {
            field.name
            for field in make_form()
            if not isinstance(field, (SubmitField, ButtonField, CSRFTokenField))
        }

    assert fields <= options
