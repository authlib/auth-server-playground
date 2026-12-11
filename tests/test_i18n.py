from flask_babel import get_locale


def test_admin_page_language_comes_from_the_url(testapp):
    assert '<html lang="en"' in testapp.get("/admin/en/")
    assert '<html lang="fr"' in testapp.get("/admin/fr/")


def test_interaction_page_follows_the_browser_language(testapp):
    res = testapp.get("/interaction/persona", headers={"Accept-Language": "fr"})
    assert '<html lang="fr"' in res


def test_interaction_page_follows_the_last_admin_language(testapp):
    testapp.get("/admin/fr/")
    assert '<html lang="fr"' in testapp.get("/interaction/persona")


def test_language_links_keep_the_page(testapp):
    res = testapp.get("/admin/en/server")
    assert res.html.select_one('footer a[href="/admin/fr/server"]')


def test_admin_links_follow_the_browser_language(testapp):
    res = testapp.get("/", headers={"Accept-Language": "fr"})
    assert res.html.select_one("#home footer a")["href"] == "/admin/fr/"


def test_default_locale_outside_a_request(app):
    with app.app_context():
        assert str(get_locale()) == "en"


def test_ui_locales_are_limited_to_the_supported_languages(testapp, configure):
    configure(metadata={"ui_locales_supported": ["en"]})
    res = testapp.get("/interaction/persona?ui_locales=fr")
    assert '<html lang="en"' in res.text


def test_language_links_reload_the_page(testapp):
    res = testapp.get("/admin/en/server")
    assert (
        res.html.select_one('footer a[href="/admin/fr/server"]')["hx-boost"] == "false"
    )
