"""The options, the confirmation and the output of the commands."""

import functools
import json
import sys
from collections.abc import Callable
from collections.abc import Container
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from typing import ParamSpec
from typing import TypeVar

import click

from .. import create_app
from ..models import db
from ..settings import load_json

P = ParamSpec("P")
R = TypeVar("R")
F = TypeVar("F", bound=Callable[..., Any])


class Number(click.ParamType[int | str, str]):
    """A whole number, or an empty value."""

    name = "number"

    def convert(
        self, value: str, param: click.Parameter | None, ctx: click.Context | None
    ) -> int | str:
        if value == "":
            return value

        try:
            return int(value)
        except ValueError:
            self.fail(f"{value!r} is not a number.", param, ctx)


class JsonObject(click.ParamType[dict[str, Any] | str, str]):
    """A JSON object, or an empty value."""

    name = "json"

    def convert(
        self, value: str, param: click.Parameter | None, ctx: click.Context | None
    ) -> dict[str, Any] | str:
        if value == "":
            return value

        try:
            data = load_json(self.read(value))
        except (OSError, ValueError, RecursionError) as error:
            self.fail(str(error), param, ctx)

        if not isinstance(data, dict):
            self.fail("This is not a JSON object.", param, ctx)

        return data

    def read(self, value: str) -> str:
        return value


class JsonFile(JsonObject):
    """The path of a JSON file, - for the standard input, or an empty value."""

    name = "file"

    def read(self, value: str) -> str:
        with click.open_file(value, encoding="utf-8") as file:
            return file.read()


TYPES = {"number": Number(), "json": JsonObject(), "json_file": JsonFile()}


def option_name(name: str) -> str:
    return f"--{name.replace('_', '-')}"


@dataclass(frozen=True)
class Attribute:
    """An attribute that an option sets."""

    name: str
    kind: str = "text"
    choices: tuple[str, ...] = ()

    @property
    def help(self) -> str | None:
        parts: list[str] = []
        if self.kind == "list":
            parts.append("Can be repeated.")

        if self.choices:
            parts.append(f"Values: {', '.join(self.choices)}.")

        return " ".join(parts) or None

    def option(self) -> Callable[[F], F]:
        name = option_name(self.name)
        if self.kind == "boolean":
            return click.option(
                f"{name}/--no-{name.removeprefix('--')}", self.name, default=None
            )

        return click.option(
            name,
            self.name,
            multiple=self.kind == "list",
            type=TYPES.get(self.kind),
            help=self.help,
        )


def attribute_options(attributes: Sequence[Attribute]) -> Callable[[F], F]:
    """Add one option per attribute to a command."""

    def decorate(function: F) -> F:
        for attribute in reversed(attributes):
            function = attribute.option()(function)

        return function

    return decorate


def given_value(name: str, value: object) -> object:
    """Return the value to store. An empty option clears the attribute."""
    if isinstance(value, str):
        return value.strip() or None

    if not isinstance(value, tuple):
        return value

    value = tuple(item.strip() for item in value)
    if value == ("",):
        return []

    if "" in value:
        raise click.UsageError(
            f"{option_name(name)}: an empty value clears the list. Give it alone."
        )

    return list(value)


def given_values(values: dict[str, Any]) -> dict[str, Any]:
    """Return the values of the options that the user gave."""
    return {
        name: given_value(name, value)
        for name, value in values.items()
        if value is not None and value != ()
    }


def require_values(values: dict[str, Any]) -> dict[str, Any]:
    """Return the given values, and refuse a command without any."""
    given = given_values(values)
    if not given:
        raise click.UsageError("Give at least one option.")

    return given


class RefusedValues(click.ClickException):
    """The server refuses the values of some options."""

    exit_code = 2

    def __init__(self, errors: dict[str, str], options: Container[str]) -> None:
        super().__init__(
            "\n".join(
                f"{option_name(name) if name in options else name}: {message}"
                for name, message in errors.items()
            )
        )


def with_app(function: Callable[P, R]) -> Callable[P, R]:
    """Run the command in the context of the application."""

    @functools.wraps(function)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        with create_app().app_context():
            try:
                return function(*args, **kwargs)
            finally:
                db.session.remove()
                db.engine.dispose()

    return wrapper


yes_option = click.option("--yes", is_flag=True, help="Do not ask for a confirmation.")


def is_terminal() -> bool:
    return sys.stdin.isatty()


def confirm(question: str, yes: bool) -> None:
    """Stop the command if the user does not confirm."""
    if yes:
        return

    if not is_terminal():
        raise click.ClickException("Give --yes to confirm without a terminal.")

    click.confirm(question, abort=True, err=True)


def json_text(data: Any) -> str:
    """Return the data in JSON, with readable accents.

    UTF-8 has no lone surrogates. backslashreplace writes them as JSON does.
    """
    text = json.dumps(data, indent=2, ensure_ascii=False)
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def print_json(data: Any) -> None:
    click.echo(json_text(data))
