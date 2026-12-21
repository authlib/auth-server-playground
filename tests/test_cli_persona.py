import json
import time

import pytest
from sqlalchemy import select

from auth_server_playground.models import Consent
from auth_server_playground.models import Persona
from auth_server_playground.models import db
from auth_server_playground.personas import COMPLETE_SUB
from auth_server_playground.personas import MINIMAL_SUB


def claims(app, sub=COMPLETE_SUB):
    """Return the stored claims, without the date of the update."""
    with app.app_context():
        stored = dict(
            db.session.scalars(select(Persona).filter_by(sub=sub)).one().claims
        )

    stored.pop("updated_at", None)
    return stored


def subs(app):
    with app.app_context():
        return {persona.sub for persona in db.session.scalars(select(Persona))}


def test_list_and_show(invoke, cli_app):
    listed = json.loads(invoke("persona", "list").stdout)
    assert listed[0] == {
        "sub": COMPLETE_SUB,
        "preferred_username": "alice",
        "name": "Alice Martin",
    }
    shown = json.loads(invoke("persona", "show", "alice").stdout)
    assert shown["sub"] == COMPLETE_SUB
    assert shown["consents"] == []
    assert json.loads(invoke("persona", "show", COMPLETE_SUB).stdout) == shown


def test_the_sub_wins(invoke, cli_app):
    invoke("persona", "create", "--sub", "other", "--preferred-username", MINIMAL_SUB)
    shown = json.loads(invoke("persona", "show", MINIMAL_SUB).stdout)
    assert shown["sub"] == MINIMAL_SUB


def test_unknown_persona(invoke):
    result = invoke("persona", "show", "nobody")
    assert result.exit_code == 1
    assert "nobody" in result.stderr


def test_create(invoke, cli_app):
    result = invoke(
        "persona",
        "create",
        "--name",
        "Carol",
        "--email",
        "carol@example.org",
        "--address-locality",
        "Lyon",
        "--extra-claims",
        '{"team": "blue"}',
    )
    assert result.exit_code == 0, result.stderr
    created = json.loads(result.stdout)
    assert claims(cli_app, created["sub"]) == {
        "name": "Carol",
        "email": "carol@example.org",
        "email_verified": False,
        "address": {"locality": "Lyon"},
        "team": "blue",
    }


def test_set_changes_only_the_given_claims(invoke, cli_app):
    before = claims(cli_app)
    result = invoke(
        "persona",
        "set",
        "alice",
        "--nickname",
        "Al",
        "--middle-name",
        "",
        "--address-region",
        "",
        "--no-email-verified",
    )
    assert result.exit_code == 0, result.stderr
    del before["middle_name"]
    del before["address"]["region"]
    assert claims(cli_app) == {**before, "nickname": "Al", "email_verified": False}


def test_extra_claims_replace_the_previous_ones(invoke, cli_app):
    before = claims(cli_app)
    arguments = ("persona", "set", "alice", "--extra-claims")
    invoke(*arguments, '{"team": "blue"}')
    invoke(*arguments, '{"role": "admin"}')
    assert claims(cli_app) == {**before, "role": "admin"}
    invoke(*arguments, "")
    assert claims(cli_app) == before


@pytest.mark.parametrize(
    "value", ["nope", "[]", '{"a": NaN}', '{"a": 1e999}', '{"name": "Carol"}']
)
def test_wrong_extra_claims(invoke, cli_app, value):
    before = claims(cli_app)
    result = invoke("persona", "set", "alice", "--extra-claims", value)
    assert result.exit_code == 2
    assert "--extra-claims" in result.stderr
    assert claims(cli_app) == before


def test_cleared_contact_is_no_longer_verified(invoke, cli_app):
    invoke("persona", "set", "alice", "--email", "", "--phone-number", "")
    stored = claims(cli_app)
    for name in ("email", "email_verified", "phone_number", "phone_number_verified"):
        assert name not in stored


def test_verified_needs_its_claim(invoke, cli_app):
    result = invoke("persona", "create", "--email-verified", "--birthdate", "tomorrow")
    assert result.exit_code == 2
    assert "--email-verified: Needs --email." in result.stderr
    assert "--birthdate: Use an existing date" in result.stderr
    assert len(subs(cli_app)) == 2


def test_change_the_sub(invoke, cli_app):
    assert invoke("persona", "set", "alice", "--sub", MINIMAL_SUB).exit_code == 2
    assert invoke("persona", "set", "alice", "--sub", "alice-sub").exit_code == 0
    assert subs(cli_app) == {"alice-sub", MINIMAL_SUB}


def test_create_random(invoke, cli_app):
    result = invoke("persona", "create-random", "--locale", "fr_FR")
    created = json.loads(result.stdout)
    assert claims(cli_app, created["sub"])["locale"] == "fr-FR"
    assert invoke("persona", "create-random", "--locale", "xx").exit_code == 2


def test_redraw_avatar(invoke, cli_app, monkeypatch):
    monkeypatch.setattr(
        "auth_server_playground.personas.render_avatar", lambda: "<svg>new</svg>"
    )
    assert invoke("persona", "redraw-avatar", "alice").exit_code == 0
    with cli_app.app_context():
        persona = db.session.scalars(select(Persona).filter_by(sub=COMPLETE_SUB)).one()
        assert persona.picture_svg == "<svg>new</svg>"


def test_revoke_consent(invoke, cli_app):
    with cli_app.app_context():
        persona = db.session.scalars(select(Persona).filter_by(sub=COMPLETE_SUB)).one()
        db.session.add(
            Consent(
                persona_id=persona.id,
                client_id="demo",
                scope="openid",
                granted_at=int(time.time()),
            )
        )
        db.session.commit()

    shown = json.loads(invoke("persona", "show", "alice").stdout)
    assert shown["consents"] == [{"client_id": "demo", "scope": "openid"}]
    arguments = ("persona", "revoke-consent", "alice", "demo")
    assert invoke(*arguments).exit_code == 0
    result = invoke(*arguments)
    assert result.exit_code == 1
    assert "demo" in result.stderr


def test_delete(invoke, cli_app):
    assert invoke("persona", "delete", "alice", "nobody", "--yes").exit_code == 1
    assert invoke("persona", "delete", "alice").exit_code == 1
    assert len(subs(cli_app)) == 2
    result = invoke("persona", "delete", "alice", COMPLETE_SUB, "--yes")
    assert result.exit_code == 0
    assert subs(cli_app) == {MINIMAL_SUB}
