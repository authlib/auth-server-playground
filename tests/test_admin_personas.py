import pytest
from sqlalchemy import func
from sqlalchemy import select

from auth_server_playground.models import Persona
from auth_server_playground.models import Token
from auth_server_playground.models import db
from tests.utils import htmx_post
from tests.utils import password_token
from tests.utils import section_of


def text(res, selector):
    return res.html.select_one(selector).get_text(" ", strip=True)


def stored(app, sub):
    with app.app_context():
        persona = db.session.scalars(select(Persona).filter_by(sub=sub)).one()
        return {"id": persona.id, "claims": persona.claims, "svg": persona.picture_svg}


def test_personas_list(testapp, persona, other_persona):
    res = testapp.get("/admin/en/personas")
    assert persona["sub"] in res
    assert other_persona["sub"] in res
    assert res.html.select_one(f'img[src$="/personas/{persona["id"]}/picture.svg"]')


def test_create_persona(app, testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["sub"] = "carol-sub"
    form["preferred_username"] = "carol"
    form["email"] = "carol@example.com"
    form["email_verified"] = True
    form["birthdate"] = "1985-04-02"
    form["zoneinfo-query"] = "Europe/Paris"
    form["zoneinfo-value"].force_value("Europe/Paris")
    form["address_locality"] = "Lyon"
    form["extra_claims"] = '{"department": "R&D"}'
    res = form.submit()
    claims = stored(app, "carol-sub")["claims"]
    assert res.location.endswith(f"/admin/en/personas/{stored(app, 'carol-sub')['id']}")
    assert claims["preferred_username"] == "carol"
    assert claims["email_verified"] is True
    assert claims["birthdate"] == "1985-04-02"
    assert claims["zoneinfo"] == "Europe/Paris"
    assert claims["address"] == {"locality": "Lyon"}
    assert claims["department"] == "R&D"
    assert claims["updated_at"]
    assert "name" not in claims
    assert "phone_number_verified" not in claims
    assert stored(app, "carol-sub")["svg"].startswith("<svg")


def test_generated_sub(app, testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["preferred_username"] = "dave"
    form.submit()
    with app.app_context():
        persona = db.session.scalars(
            select(Persona).filter(
                Persona.claims["preferred_username"].as_string() == "dave"
            )
        ).one()
        assert persona.sub


def test_username_must_be_unique(testapp, persona):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["preferred_username"] = persona["preferred_username"]
    assert "already" in text(form.submit(), "#wrap-preferred_username")


def test_sub_must_be_unique(testapp, persona):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["sub"] = persona["sub"]
    assert "already" in text(form.submit(), "#wrap-sub")


@pytest.mark.parametrize("value", ["[1, 2]", "{not json", '{"email": "x@example.com"}'])
def test_invalid_extra_claims(app, testapp, value):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["extra_claims"] = value
    res = form.submit()
    assert res.status_int == 200
    assert text(res, "#extra_claims-error")
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(Persona)) == 2


def test_edit_persona(app, testapp, persona):
    before = stored(app, persona["sub"])
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    assert form["address_locality"].value == "Paris"
    form["nickname"] = "Al"
    form.submit()
    after = stored(app, persona["sub"])
    assert after["claims"]["nickname"] == "Al"
    assert after["claims"]["updated_at"] >= before["claims"]["updated_at"]
    assert after["claims"]["address"] == before["claims"]["address"]
    assert after["svg"] == before["svg"]


def test_edit_keeps_the_extra_claims(app, testapp, persona):
    with app.app_context():
        row = db.session.get(Persona, persona["id"])
        row.claims = {**row.claims, "department": "R&D"}
        db.session.commit()

    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    assert "department" in form["extra_claims"].value
    form.submit()
    assert stored(app, persona["sub"])["claims"]["department"] == "R&D"


def test_random_persona_from_admin(app, testapp):
    form = testapp.get("/admin/en/personas").forms["random"]
    form["random-locale"] = "fr_FR"
    res = form.submit()
    with app.app_context():
        persona = db.session.scalars(
            select(Persona).order_by(Persona.id.desc())
        ).first()
        assert persona.claims["locale"] == "fr-FR"

    assert res.location.endswith(f"/admin/en/personas/{persona.id}")


def test_redraw_avatar(app, testapp, persona):
    before = stored(app, persona["sub"])["svg"]
    testapp.get(f"/admin/en/personas/{persona['id']}").forms["avatar"].submit()
    assert stored(app, persona["sub"])["svg"] != before


def test_picture(testapp, persona):
    res = testapp.get(f"/personas/{persona['id']}/picture.svg")
    assert res.content_type == "image/svg+xml"
    assert "default-src 'none'" in res.headers["Content-Security-Policy"]


def test_no_picture(testapp, other_persona):
    testapp.get(f"/personas/{other_persona['id']}/picture.svg", status=404)


def test_unknown_persona(testapp):
    testapp.get("/admin/en/personas/999", status=404)
    testapp.get("/personas/999/picture.svg", status=404)


def test_delete_persona_with_its_tokens(app, testapp, client, persona, legacy_grants):
    password_token(testapp, client, persona)
    res = testapp.get(f"/admin/en/personas/{persona['id']}").forms["delete"].submit()
    assert res.location.endswith("/admin/en/personas")
    with app.app_context():
        assert db.session.get(Persona, persona["id"]) is None
        assert (
            db.session.scalar(
                select(func.count())
                .select_from(Token)
                .filter_by(persona_id=persona["id"])
            )
            == 0
        )


def test_persona_page_has_unique_ids(testapp, persona):
    res = testapp.get(f"/admin/en/personas/{persona['id']}")
    ids = [element["id"] for element in res.html.select("[id]")]
    assert len(ids) == len(set(ids))


def test_random_persona_from_the_selector(app, testapp):
    page = testapp.get("/interaction/persona?next=/admin/en/")
    res = page.forms["random"].submit()
    assert res.location == "/admin/en/"
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(Persona)) == 3

    assert "Forget persona" in testapp.get("/admin/en/")


def test_random_persona_follows_the_language(app, testapp):
    page = testapp.get("/interaction/persona", headers={"Accept-Language": "fr"})
    page.forms["random"].submit(headers={"Accept-Language": "fr"})
    with app.app_context():
        persona = db.session.scalars(
            select(Persona).order_by(Persona.id.desc())
        ).first()
        assert persona.claims["locale"] == "fr-FR"


def test_selector_shows_the_avatars(testapp, persona):
    res = testapp.get("/interaction/persona")
    assert res.html.select_one(f'img[src$="/personas/{persona["id"]}/picture.svg"]')


def test_edit_a_minimal_persona(app, testapp, other_persona):
    form = testapp.get(f"/admin/en/personas/{other_persona['id']}").forms["persona"]
    assert form["birthdate"].value == ""
    form.submit()
    claims = stored(app, other_persona["sub"])["claims"]
    assert "birthdate" not in claims
    assert "address" not in claims


def test_picture_claim_replaces_the_avatar(app, testapp, persona):
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    form["picture"] = "https://alice.example/photo.png"
    form.submit()
    res = testapp.get("/admin/en/personas")
    assert res.html.select_one('img[src="https://alice.example/photo.png"]')


def test_subject_with_a_slash(app, testapp, persona):
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    form["sub"] = "users/42"
    form.submit()
    res = testapp.get("/admin/en/personas")
    url = res.html.select_one(f'img[src$="/personas/{persona["id"]}/picture.svg"]')
    testapp.get(url["src"])


@pytest.mark.parametrize("value", ["x" * 256, "émile"])
def test_invalid_subject(testapp, value):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["sub"] = value
    assert "ASCII" in text(form.submit(), "#wrap-sub")


@pytest.mark.parametrize("value", ["1990", "0000-12-10", "1990-12-10"])
def test_partial_birthdate(app, testapp, value):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["sub"] = "born"
    form["birthdate"] = value
    form.submit()
    assert stored(app, "born")["claims"]["birthdate"] == value
    page = testapp.get(f"/admin/en/personas/{stored(app, 'born')['id']}")
    assert page.forms["persona"]["birthdate"].value == value


def test_invalid_birthdate(testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["birthdate"] = "10/12/1990"
    assert text(form.submit(), "#birthdate-error")


def test_blank_extra_claims(app, testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["sub"] = "blank"
    form["extra_claims"] = "  \n "
    form.submit()
    assert stored(app, "blank")


def test_edit_keeps_unknown_address_keys(app, testapp, persona):
    with app.app_context():
        row = db.session.get(Persona, persona["id"])
        row.claims = {**row.claims, "address": {"locality": "Paris", "floor": "3"}}
        db.session.commit()

    testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"].submit()
    address = stored(app, persona["sub"])["claims"]["address"]
    assert address == {"locality": "Paris", "floor": "3"}


def test_no_redraw_with_a_picture_claim(testapp, persona):
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    form["picture"] = "https://alice.example/photo.png"
    form.submit()
    assert "avatar" not in testapp.get(f"/admin/en/personas/{persona['id']}").forms


def test_redraw_updates_updated_at(app, testapp, persona):
    with app.app_context():
        row = db.session.get(Persona, persona["id"])
        row.claims = {**row.claims, "updated_at": 1}
        db.session.commit()

    testapp.get(f"/admin/en/personas/{persona['id']}").forms["avatar"].submit()
    assert stored(app, persona["sub"])["claims"]["updated_at"] > 1


def test_random_form_follows_the_language(testapp):
    form = testapp.get("/admin/fr/personas").forms["random"]
    assert form["random-locale"].value == "fr_FR"


def test_birthdate_that_does_not_exist(testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["birthdate"] = "1990-02-30"
    assert text(form.submit(), "#birthdate-error")


@pytest.mark.parametrize(
    ("lang", "label"),
    [("en", "fr-FR — French (France)"), ("fr", "fr-FR — français (France)")],
)
def test_locale_shows_its_name_in_the_interface_language(testapp, persona, lang, label):
    res = testapp.get(f"/admin/{lang}/personas/{persona['id']}")
    assert res.html.select_one("#locale-query")["value"] == label


def test_time_zone_suggestions(testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["zoneinfo-query"] = "europe/par"
    res = htmx_post(form, "zoneinfo-suggestions")
    assert "Europe/Paris" in res.text


def test_clear_the_time_zone(app, testapp, persona):
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    form["zoneinfo-query"] = ""
    assert form["zoneinfo-value"].value == "Europe/Paris"
    form.submit()
    assert "zoneinfo" not in stored(app, persona["sub"])["claims"]


def test_time_zone_text_not_picked(app, testapp, persona):
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    form["zoneinfo-query"] = "Europe/Pa"
    res = form.submit()
    assert res.status_int == 200
    assert text(res, "#zoneinfo-error") == "Choose a suggestion or clear the text."
    assert stored(app, persona["sub"])["claims"]["zoneinfo"] == "Europe/Paris"


def test_unknown_time_zone(app, testapp, persona):
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    form["zoneinfo-query"] = "Mars/Olympus"
    form["zoneinfo-value"].force_value("Mars/Olympus")
    res = form.submit()
    assert text(res, "#zoneinfo-error") == "Not a valid choice."
    assert stored(app, persona["sub"])["claims"]["zoneinfo"] == "Europe/Paris"


@pytest.mark.parametrize(
    ("lang", "label"),
    [("en", "de-DE — German (Germany)"), ("fr", "de-DE — allemand (Allemagne)")],
)
def test_locale_text_is_the_label_of_the_value(app, testapp, persona, lang, label):
    form = testapp.get(f"/admin/{lang}/personas/{persona['id']}").forms["persona"]
    form["locale-query"] = label
    form["locale-value"].force_value("de-DE")
    form.submit()
    assert stored(app, persona["sub"])["claims"]["locale"] == "de-DE"


def test_time_zone_suggestions_go_past_ten(testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["zoneinfo-query"] = "europe"
    res = htmx_post(form, "zoneinfo-suggestions")
    assert "Europe/Paris" in res.text


def test_time_zone_suggestions_put_the_exact_match_first(testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["zoneinfo-query"] = "UTC"
    res = htmx_post(form, "zoneinfo-suggestions")
    assert res.html.select_one("button")["data-value"] == "UTC"


def test_time_zone_shows_one_error(testapp, persona):
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    form["zoneinfo-query"] = "Mars"
    form["zoneinfo-value"].force_value("Mars/Olympus")
    res = form.submit()
    assert text(res, "#zoneinfo-error") == "Choose a suggestion or clear the text."


def test_locale_suggestions_go_past_ten(testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["locale-query"] = "fr"
    res = htmx_post(form, "locale-suggestions")
    assert "fr-FR — French (France)" in res.text


@pytest.mark.parametrize(
    ("lang", "label"), [("en", "fr — French"), ("fr", "fr — français")]
)
def test_locale_suggestions_start_with_the_tags_that_match(testapp, lang, label):
    form = testapp.get(f"/admin/{lang}/personas/new").forms["persona"]
    form["locale-query"] = "fr"
    res = htmx_post(form, "locale-suggestions")
    assert res.html.select_one("button").text == label


def test_unknown_locale_shows_its_tag(app, testapp, persona):
    with app.app_context():
        row = db.session.get(Persona, persona["id"])
        row.claims = {**row.claims, "locale": "xx-YY"}
        db.session.commit()

    res = testapp.get(f"/admin/en/personas/{persona['id']}")
    assert res.html.select_one("#locale-query")["value"] == "xx-YY"


def test_edit_keeps_unknown_zoneinfo_and_locale(app, testapp, persona):
    with app.app_context():
        row = db.session.get(Persona, persona["id"])
        row.claims = {**row.claims, "zoneinfo": "Etc/Unknown", "locale": "en-us"}
        db.session.commit()

    testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"].submit()
    claims = stored(app, persona["sub"])["claims"]
    assert claims["zoneinfo"] == "Etc/Unknown"
    assert claims["locale"] == "en-us"


def test_persona_form_sections(testapp, persona):
    res = testapp.get(f"/admin/en/personas/{persona['id']}")
    headings = [
        h.get_text(" ", strip=True) for h in res.html.select("#persona section > h3")
    ]
    assert headings == [
        "Identity",
        "Profile",
        "Contact",
        "Language and time zone",
        "Address address",
        "Other claims",
    ]
    assert section_of(res, "middle_name") == "Identity"
    assert section_of(res, "picture") == "Profile"
    assert section_of(res, "phone_number_verified") == "Contact"
    assert section_of(res, "locale") == "Language and time zone"
    assert section_of(res, "address_region") == "Address address"
    assert section_of(res, "extra_claims") == "Other claims"


def test_verified_flags_follow_their_claim(testapp):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    assert form.response.html.select_one("#wrap-email_verified").has_attr("hidden")
    assert form.response.html.select_one("#wrap-phone_number_verified").has_attr(
        "hidden"
    )
    form["email"] = "eve@example.com"
    res = htmx_post(form, "email_verified")
    assert not res.html.select_one("#wrap-email_verified").has_attr("hidden")
    form["phone_number"] = "+33 1 23 45 67 89"
    res = htmx_post(form, "phone_number_verified")
    assert not res.html.select_one("#wrap-phone_number_verified").has_attr("hidden")


def test_persona_form_has_no_browser_validation(testapp):
    res = testapp.get("/admin/en/personas/new")
    assert res.html.select_one("form#persona").has_attr("novalidate")


@pytest.mark.parametrize(
    ("lang", "name"), [("en", "Remove Europe/Paris"), ("fr", "Retirer Europe/Paris")]
)
def test_time_zone_shows_its_value_in_the_input(testapp, persona, lang, name):
    res = testapp.get(f"/admin/{lang}/personas/{persona['id']}")
    assert res.html.select_one("#zoneinfo-query")["value"] == "Europe/Paris"
    remove = res.html.select_one("#zoneinfo-value [data-combobox-remove]")
    assert remove["aria-label"] == name


def test_time_zone_error_goes_on_the_query_input(testapp, persona):
    form = testapp.get(f"/admin/en/personas/{persona['id']}").forms["persona"]
    form["zoneinfo-query"] = "Europe/Pa"
    res = form.submit()
    query = res.html.select_one("#zoneinfo-query")
    assert query["aria-invalid"] == "true"
    assert query["aria-describedby"] == "zoneinfo-error"
    assert res.html.select_one("#wrap-zoneinfo label")["for"] == "zoneinfo-query"
    assert res.html.select_one("#wrap-zoneinfo label")["id"] == "zoneinfo-label"


def test_extra_claims_refuse_nan(testapp):
    """NaN is not JSON (RFC 8259 §6)."""
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form["extra_claims"] = '{"a": NaN}'
    assert text(form.submit(), "#extra_claims-error")


@pytest.mark.parametrize("name", ["profile", "website", "picture"])
def test_claim_that_is_not_a_web_url(testapp, name):
    form = testapp.get("/admin/en/personas/new").forms["persona"]
    form[name] = "ftp://alice.test/"
    res = form.submit()
    assert text(res, f"#{name}-error") == "This is not an http or https URL."
