import datetime
import functools
import re
import secrets
import time
import unicodedata
import uuid
import zoneinfo
from collections.abc import Sequence
from typing import Any

import python_avatars
from authlib.oidc.core import UserInfo
from babel import localedata
from faker import Faker
from sqlalchemy import select

from .models import Persona
from .models import db
from .outbound import is_web_url

#: The Faker locales offered for random personas, with their time zone.
RANDOM_LOCALES = {
    "en_US": "America/New_York",
    "fr_FR": "Europe/Paris",
    "de_DE": "Europe/Berlin",
    "es_ES": "Europe/Madrid",
    "pt_BR": "America/Sao_Paulo",
    "ja_JP": "Asia/Tokyo",
}

COMPLETE_SUB = "c0a1e3d2-7b5f-4e7a-9d2c-1f6b8a4e5c3d"
MINIMAL_SUB = "5e8d2b1a-3c4f-4a6e-8b7d-9f0e1a2b3c4d"

#: The standard claims (OIDC Core §5.1), and the members of the address claim.
STANDARD_CLAIMS = (
    "sub",
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "email",
    "email_verified",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
    "phone_number_verified",
    "address",
    "updated_at",
)
ADDRESS_FIELDS = (
    "formatted",
    "street_address",
    "locality",
    "region",
    "postal_code",
    "country",
)

#: The types of the standard claims.
STRING_CLAIMS = (
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "email",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
)
BOOLEAN_CLAIMS = ("email_verified", "phone_number_verified")


def invalid_claims(claims: dict[str, Any]) -> list[str]:
    """Return the standard claims whose value has the wrong type."""
    invalid = [
        key
        for key in STRING_CLAIMS
        if key in claims and not isinstance(claims[key], str)
    ]
    invalid += [
        key
        for key in BOOLEAN_CLAIMS
        if key in claims and not isinstance(claims[key], bool)
    ]
    updated_at = claims.get("updated_at")
    if "updated_at" in claims and (
        not isinstance(updated_at, int) or isinstance(updated_at, bool)
    ):
        invalid.append("updated_at")

    address = claims.get("address")
    if "address" in claims and not (
        isinstance(address, dict)
        and all(isinstance(value, str) for value in address.values())
    ):
        invalid.append("address")

    return invalid


def is_valid_sub(value: object) -> bool:
    """Per OIDC Core §2, a sub is at most 255 ASCII characters."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= 255
        and value.isascii()
        and value.isprintable()
    )


def default_personas() -> list[Persona]:
    """Return the personas of a new database: one complete, one minimal."""
    now = int(time.time())
    complete = Persona(
        sub=COMPLETE_SUB,
        picture_svg=render_avatar(),
        claims={
            "name": "Alice Martin",
            "given_name": "Alice",
            "family_name": "Martin",
            "middle_name": "Claire",
            "nickname": "Ali",
            "preferred_username": "alice",
            "profile": "https://alice.example/profile",
            "website": "https://alice.example",
            "email": "alice@example.com",
            "email_verified": True,
            "gender": "female",
            "birthdate": "1990-12-10",
            "zoneinfo": "Europe/Paris",
            "locale": "fr-FR",
            "phone_number": "+33 1 23 45 67 89",
            "phone_number_verified": True,
            "address": {
                "formatted": "1 rue de la Paix\n75002 Paris\nFrance",
                "street_address": "1 rue de la Paix",
                "locality": "Paris",
                "region": "Île-de-France",
                "postal_code": "75002",
                "country": "France",
            },
            "updated_at": now,
        },
    )
    # Missing claims are left out, not returned as null (OpenID Connect Core §5.3.2).
    minimal = Persona(
        sub=MINIMAL_SUB,
        claims={
            "preferred_username": "bob",
            "email": "bob@example.com",
            "email_verified": False,
            "updated_at": now,
        },
    )
    return [complete, minimal]


def user_info(
    persona: Persona, scope: str, claims: dict[str, Any] | None = None
) -> UserInfo:
    """Return the claims of the persona that the scope and the claims request give.

    The sub is the local one. The get_client_sub hooks give the sub of the client.
    """
    info = UserInfo(persona.claims, sub=persona.sub)
    if persona.picture_url:
        info["picture"] = persona.picture_url

    return info.filter(scope, claims)


def find_by_username(username: str) -> Persona | None:
    return db.session.scalar(
        select(Persona).where(
            Persona.claims["preferred_username"].as_string() == username
        )
    )


def render_avatar() -> str:
    return python_avatars.Avatar.random().render()


def random_locale_for(language: str) -> str:
    """Return the Faker locale of the random personas for an interface language."""
    for locale in RANDOM_LOCALES:
        if locale.startswith(f"{language}_"):
            return locale

    return "en_US"


def create_random_persona(locale: str) -> Persona:
    """Create a random persona in the database, and return it."""
    persona = random_persona(locale)
    db.session.add(persona)
    db.session.commit()
    return persona


def username_from(given_name: str, family_name: str) -> str:
    """Return a lower case ASCII username built from the names, maybe empty."""
    text = unicodedata.normalize("NFKD", f"{given_name[:1]}{family_name}")
    return re.sub(r"[^a-z0-9]", "", text.encode("ascii", "ignore").decode().lower())


def unique_username(username: str) -> str:
    candidate = username
    while find_by_username(candidate) is not None:
        candidate = f"{username}{secrets.randbelow(10000)}"

    return candidate


def random_persona(locale: str) -> Persona:
    """Return a persona with all the standard claims, from a Faker locale."""
    fake = Faker(locale)
    female = fake.boolean()
    first_name = fake.first_name_female if female else fake.first_name_male
    given_name = first_name()
    family_name = fake.last_name()
    # Names in other scripts give no ASCII username: Faker makes one instead.
    username = unique_username(
        username_from(given_name, family_name) or fake.user_name()
    )
    street = fake.street_address()
    locality = fake.city()
    postal_code = fake.postcode()
    country = fake.current_country()
    return Persona(
        sub=str(uuid.uuid4()),
        picture_svg=render_avatar(),
        claims={
            "name": f"{given_name} {family_name}",
            "given_name": given_name,
            "family_name": family_name,
            "middle_name": first_name(),
            "nickname": given_name,
            "preferred_username": username,
            "profile": f"https://{username}.example/profile",
            "website": f"https://{username}.example",
            # example.com is reserved for documentation (RFC 2606).
            "email": f"{username}@example.com",
            "email_verified": True,
            "gender": "female" if female else "male",
            "birthdate": fake.date_of_birth(minimum_age=18, maximum_age=90).isoformat(),
            "zoneinfo": RANDOM_LOCALES[locale],
            "locale": locale.replace("_", "-"),
            "phone_number": fake.phone_number(),
            "phone_number_verified": fake.boolean(),
            "address": {
                "formatted": f"{street}\n{postal_code} {locality}\n{country}",
                "street_address": street,
                "locality": locality,
                "postal_code": postal_code,
                "country": country,
            },
            "updated_at": int(time.time()),
        },
    )


#: The forms of a birthdate: a full date, a year, or a day without year (OIDC Core §5.1).
BIRTHDATE_PATTERN = re.compile(r"\d{4}(-\d{2}-\d{2})?")


@functools.cache
def time_zones() -> Sequence[str]:
    return sorted(zoneinfo.available_timezones())


@functools.cache
def locales() -> Sequence[str]:
    return sorted(tag.replace("_", "-") for tag in localedata.locale_identifiers())


URL_CLAIMS = ("profile", "website", "picture")


def is_birthdate(value: str) -> bool:
    """Per OIDC Core §5.1: a full date, a year, or a day with the year 0000."""
    if not BIRTHDATE_PATTERN.fullmatch(value):
        return False

    if len(value) == 4:
        return True

    # 0000 is the year of a birthdate without year. 2000 accepts 29 February.
    year = "2000" if value.startswith("0000") else value[:4]
    try:
        datetime.date.fromisoformat(year + value[4:])
    except ValueError:
        return False

    return True


def persona_errors(
    sub: str | None, claims: dict[str, Any], persona: Persona | None = None
) -> dict[str, str]:
    """Return the errors of a persona, by claim.

    The stored time zone and locale of `persona` stay accepted. An empty sub
    is accepted: save_persona generates it.
    """
    if invalid := invalid_claims(claims):
        return {key: "This value has the wrong type." for key in invalid}

    errors: dict[str, str] = {}
    if sub and not is_valid_sub(sub):
        errors["sub"] = "Use at most 255 printable ASCII characters."
    elif sub and db.session.scalar(select(Persona).filter_by(sub=sub)) not in (
        None,
        persona,
    ):
        errors["sub"] = "A persona already uses this subject."

    username = claims.get("preferred_username")
    if username and find_by_username(username) not in (None, persona):
        errors["preferred_username"] = "A persona already uses this username."

    for key in URL_CLAIMS:
        if claims.get(key) and not is_web_url(claims[key]):
            errors[key] = "Use an http or https URL."

    if claims.get("birthdate") and not is_birthdate(claims["birthdate"]):
        errors["birthdate"] = "Use an existing date, as YYYY-MM-DD, YYYY or 0000-MM-DD."

    stored = persona.claims if persona else {}
    for key, known_values in (("zoneinfo", time_zones), ("locale", locales)):
        value = claims.get(key)
        if value and value != stored.get(key) and value not in known_values():
            errors[key] = "Unknown value."

    return errors


def save_persona(
    sub: str | None, claims: dict[str, Any], persona: Persona | None = None
) -> Persona:
    """Create or update the persona, and return it."""
    if persona is None:
        persona = Persona(picture_svg=render_avatar())
        db.session.add(persona)

    persona.sub = sub or str(uuid.uuid4())
    persona.claims = {**claims, "updated_at": int(time.time())}
    db.session.commit()
    return persona


def redraw_avatar(persona: Persona) -> None:
    """Draw a new avatar. The picture claim changes with it."""
    persona.picture_svg = render_avatar()
    persona.claims = {**persona.claims, "updated_at": int(time.time())}
    db.session.commit()
