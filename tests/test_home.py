def test_home_shows_the_discovery_urls(testapp):
    res = testapp.get("/")
    values = [field["value"] for field in res.html.select("#home input.copy-value")]
    assert values == [
        "http://localhost",
        "http://localhost/.well-known/oauth-authorization-server",
        "http://localhost/.well-known/openid-configuration",
    ]


def test_home_without_openid(testapp, configure):
    configure(metadata={"scopes_supported": ["profile"]})
    res = testapp.get("/")
    assert "openid-configuration" not in res


def test_home_shows_no_persona(testapp, persona):
    res = testapp.get("/")
    assert "Alice" not in res
    assert "picture.svg" not in res


def test_public_pages_link_to_the_home_page(testapp):
    res = testapp.get("/interaction/persona")
    assert res.html.select_one("header h1 a")["href"] == "/"


def test_admin_pages_link_to_the_admin_home_page(testapp):
    res = testapp.get("/admin/en/server")
    assert res.html.select_one("header h1 a")["href"] == "/admin/en/"


def test_admin_redirects_to_its_language(testapp):
    headers = {"Accept-Language": "fr"}
    res = testapp.get("/admin", headers=headers).follow(headers=headers)
    assert res.location.endswith("/admin/fr/")


def test_only_the_admin_starts_with_admin(app):
    """A proxy can restrict the admin pages and API with one /admin/ prefix."""
    for rule in app.url_map.iter_rules():
        is_admin = (
            rule.endpoint.startswith(("admin.", "api."))
            or rule.endpoint == "admin_root"
        )
        assert rule.rule.startswith("/admin") == is_admin, rule.rule


def test_admin_pages_load_without_a_full_reload(testapp):
    res = testapp.get("/admin/en/")
    for landmark in ("header", "main", "footer"):
        assert res.html.select_one(f"body > {landmark}")["hx-boost:inherited"] == "true"

    assert not res.html.select_one("body").has_attr("hx-boost:inherited")


def test_public_pages_reload_in_full(testapp):
    for url in ("/", "/interaction/persona"):
        assert not testapp.get(url).html.select("[hx-boost\\:inherited]")


def test_slow_admin_forms_reload_in_full(logged_in):
    res = logged_in.get("/admin/en/snapshot")
    assert res.html.select_one("form#import")["hx-boost"] == "false"
    assert res.html.select_one("form#forget")["hx-boost"] == "false"


def test_admin_forms_replace_the_page_in_the_history(testapp):
    res = testapp.get("/admin/en/server")
    assert res.html.select_one("form#defaults")["hx-replace-url"] == "true"
    assert res.html.select_one("form#server")["hx-boost"] == "false"
