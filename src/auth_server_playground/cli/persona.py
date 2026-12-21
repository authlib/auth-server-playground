"""The commands of the personas."""

from collections.abc import Container
from typing import Any

import click
from sqlalchemy import select

from ..models import Consent
from ..models import Persona
from ..models import db
from ..personas import ADDRESS_FIELDS
from ..personas import BOOLEAN_CLAIMS
from ..personas import RANDOM_LOCALES
from ..personas import STANDARD_CLAIMS
from ..personas import STRING_CLAIMS
from ..personas import create_random_persona
from ..personas import find_by_username
from ..personas import persona_errors
from ..personas import redraw_avatar
from ..personas import save_persona
from ..store import delete_persona
from ..store import revoke_consent
from .options import Attribute
from .options import RefusedValues
from .options import attribute_options
from .options import confirm
from .options import given_values
from .options import option_name
from .options import print_json
from .options import require_values
from .options import with_app
from .options import yes_option

ADDRESS_PREFIX = "address_"
PERSONA_ATTRIBUTES = [
    Attribute("sub"),
    *(Attribute(claim) for claim in STRING_CLAIMS),
    *(Attribute(claim, "boolean") for claim in BOOLEAN_CLAIMS),
    *(Attribute(f"{ADDRESS_PREFIX}{member}") for member in ADDRESS_FIELDS),
    Attribute("extra_claims", "json"),
]
#: The claims that tell whether another claim is verified.
VERIFIED_CLAIMS = {
    "email_verified": "email",
    "phone_number_verified": "phone_number",
}


def find_persona(identifier: str) -> Persona:
    """Return the persona with this sub, else with this username."""
    persona = db.session.scalar(select(Persona).filter_by(sub=identifier))
    persona = persona or find_by_username(identifier)
    if persona is None:
        raise click.ClickException(f"No persona {identifier}.")

    return persona


def print_persona(persona: Persona) -> None:
    print_json(
        {
            "sub": persona.sub,
            "claims": persona.claims,
            "consents": [
                {"client_id": consent.client_id, "scope": consent.scope}
                for consent in persona.consents
            ],
        }
    )


def set_or_remove(target: dict[str, Any], key: str, value: object) -> None:
    if value is None:
        target.pop(key, None)
    else:
        target[key] = value


def updated_claims(stored: dict[str, Any], given: dict[str, Any]) -> dict[str, Any]:
    """Return the stored claims, with the given values."""
    claims = dict(stored)
    if "extra_claims" in given:
        claims = {key: claims[key] for key in claims if key in STANDARD_CLAIMS}
        claims.update(given["extra_claims"] or {})

    address = dict(claims.pop("address", {}))
    for name, value in given.items():
        if name == "extra_claims":
            continue

        if name.startswith(ADDRESS_PREFIX):
            set_or_remove(address, name.removeprefix(ADDRESS_PREFIX), value)
        else:
            set_or_remove(claims, name, value)

    if address:
        claims["address"] = address

    return claims


def store_persona(
    given: dict[str, Any], options: Container[str], persona: Persona | None = None
) -> None:
    """Check the persona as the form does, then store it and print it."""
    if standard := sorted(set(given.get("extra_claims") or {}) & set(STANDARD_CLAIMS)):
        raise RefusedValues(
            {"extra_claims": f"These are standard claims: {', '.join(standard)}."},
            options,
        )

    stored = persona.claims if persona else {}
    sub = given.pop("sub", persona.sub if persona else None)
    claims = updated_claims(stored, given)
    errors: dict[str, str] = {}
    for name, claim in VERIFIED_CLAIMS.items():
        if claims.get(claim):
            claims.setdefault(name, False)
        elif name in given:
            errors[name] = f"Needs {option_name(claim)}."
        else:
            claims.pop(name, None)

    errors = {**persona_errors(sub, claims, persona), **errors}
    if errors:
        raise RefusedValues(errors, options)

    print_persona(save_persona(sub, claims, persona))


@click.group("persona")
def persona_group() -> None:
    """Manage the personas.

    PERSONA is a sub or a preferred_username.
    """


@persona_group.command("list")
@with_app
def list_personas() -> None:
    """Print the sub and the names of the personas."""
    print_json(
        [
            {
                "sub": persona.sub,
                "preferred_username": persona.preferred_username,
                "name": persona.claims.get("name"),
            }
            for persona in db.session.scalars(select(Persona).order_by(Persona.id))
        ]
    )


@persona_group.command()
@click.argument("persona")
@with_app
def show(persona: str) -> None:
    """Print the claims and the consents of a persona."""
    print_persona(find_persona(persona))


@persona_group.command()
@attribute_options(PERSONA_ATTRIBUTES)
@with_app
def create(**values: Any) -> None:
    """Create a persona. Without --sub, the server generates one."""
    store_persona(given_values(values), values)


@persona_group.command("create-random")
@click.option("--locale", type=click.Choice(list(RANDOM_LOCALES)), default="en_US")
@with_app
def create_random(locale: str) -> None:
    """Create a persona with random claims."""
    print_persona(create_random_persona(locale))


@persona_group.command("set")
@click.argument("persona")
@attribute_options(PERSONA_ATTRIBUTES)
@with_app
def set_values(persona: str, **values: Any) -> None:
    """Change the given claims. An empty value clears the claim."""
    store_persona(require_values(values), values, find_persona(persona))


@persona_group.command("redraw-avatar")
@click.argument("persona")
@with_app
def new_avatar(persona: str) -> None:
    """Draw a new avatar."""
    redraw_avatar(find_persona(persona))


@persona_group.command("revoke-consent")
@click.argument("persona")
@click.argument("client_id")
@with_app
def remove_consent(persona: str, client_id: str) -> None:
    """Revoke the consent of a persona to a client."""
    consent = db.session.scalar(
        select(Consent).filter_by(
            persona_id=find_persona(persona).id, client_id=client_id
        )
    )
    if consent is None:
        raise click.ClickException(f"No consent to {client_id}.")

    revoke_consent(consent)


@persona_group.command()
@click.argument("personas", metavar="PERSONA...", nargs=-1, required=True)
@yes_option
@with_app
def delete(personas: tuple[str, ...], yes: bool) -> None:
    """Delete personas, with their tokens and consents."""
    found = {persona.sub: persona for persona in map(find_persona, personas)}
    confirm(f"Delete {', '.join(str(persona) for persona in found.values())}?", yes)
    for persona in found.values():
        delete_persona(persona)
