import faker.providers.internet
import pytest
from sqlalchemy import select

from auth_server_playground.models import Persona
from auth_server_playground.models import db
from auth_server_playground.personas import COMPLETE_SUB
from auth_server_playground.personas import MINIMAL_SUB
from auth_server_playground.personas import RANDOM_LOCALES
from auth_server_playground.personas import is_birthdate
from auth_server_playground.personas import persona_errors
from auth_server_playground.personas import random_locale_for
from auth_server_playground.personas import random_persona
from auth_server_playground.personas import render_avatar
from auth_server_playground.personas import save_persona
from auth_server_playground.personas import user_info
from auth_server_playground.personas import username_from


@pytest.mark.parametrize("locale", RANDOM_LOCALES)
def test_random_persona(app, locale):
    with app.app_context():
        persona = random_persona(locale)

    claims = persona.claims
    assert persona.sub
    assert claims["locale"] == locale.replace("_", "-")
    assert claims["zoneinfo"] == RANDOM_LOCALES[locale]
    assert claims["email"] == f"{claims['preferred_username']}@example.com"
    assert claims["address"]["country"]
    assert claims["name"] == f"{claims['given_name']} {claims['family_name']}"
    assert claims["updated_at"]
    assert persona.picture_svg.startswith("<svg")


def test_random_username_is_unique(app, monkeypatch):
    monkeypatch.setattr(
        "auth_server_playground.personas.username_from", lambda *names: "alice"
    )
    with app.app_context():
        assert random_persona("en_US").claims["preferred_username"] != "alice"


def test_random_username_follows_the_name(app):
    with app.app_context():
        claims = random_persona("fr_FR").claims

    expected = username_from(claims["given_name"], claims["family_name"])
    assert claims["preferred_username"] == expected


def test_username_from():
    assert username_from("Élodie", "Le Gall") == "elegall"
    assert username_from("陽子", "佐藤") == ""


def test_username_from_another_script(app, monkeypatch):
    monkeypatch.setattr(
        faker.providers.internet.Provider, "user_name", lambda self: "yoko"
    )
    with app.app_context():
        assert random_persona("ja_JP").claims["preferred_username"] == "yoko"


def test_render_avatar():
    assert render_avatar().startswith("<svg")


def test_default_personas_pictures(app):
    with app.app_context():
        assert (
            db.session.scalars(select(Persona).filter_by(sub=COMPLETE_SUB))
            .one()
            .picture_svg
        )
        assert (
            not db.session.scalars(select(Persona).filter_by(sub=MINIMAL_SUB))
            .one()
            .picture_svg
        )


def test_random_locale_for():
    assert random_locale_for("fr") == "fr_FR"
    assert random_locale_for("xx") == "en_US"


def test_user_info_without_client_keeps_the_persona_sub(app):
    with app.test_request_context():
        persona = db.session.scalars(select(Persona).filter_by(sub=COMPLETE_SUB)).one()
        assert user_info(persona, "openid")["sub"] == COMPLETE_SUB


@pytest.mark.parametrize("value", ["1990-12-10", "1990", "0000-02-29"])
def test_valid_birthdate(value):
    assert is_birthdate(value)


@pytest.mark.parametrize("value", ["tomorrow", "1990-02-30", "1990-12"])
def test_invalid_birthdate(value):
    assert not is_birthdate(value)


@pytest.mark.parametrize(
    "sub, claims, key",
    [
        ("é", {}, "sub"),
        (COMPLETE_SUB, {}, "sub"),
        ("", {"preferred_username": "alice"}, "preferred_username"),
        ("", {"website": "nope"}, "website"),
        ("", {"birthdate": "tomorrow"}, "birthdate"),
        ("", {"zoneinfo": "Europe/Nowhere"}, "zoneinfo"),
        ("", {"locale": "xx-XX"}, "locale"),
        ("", {"email_verified": "yes"}, "email_verified"),
    ],
)
def test_persona_errors(app, sub, claims, key):
    with app.app_context():
        assert list(persona_errors(sub, claims)) == [key]


def test_persona_keeps_its_own_values(app):
    with app.app_context():
        persona = db.session.scalars(select(Persona).filter_by(sub=COMPLETE_SUB)).one()
        persona.claims = {**persona.claims, "zoneinfo": "Europe/Nowhere"}
        db.session.commit()
        assert persona_errors(persona.sub, persona.claims, persona) == {}


def test_save_persona_generates_the_sub(app):
    with app.app_context():
        persona = save_persona("", {"name": "Carol"})
        assert persona.sub
        assert persona.picture_svg
        assert persona.claims["updated_at"]
