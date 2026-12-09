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
    """A proxy can restrict the admin pages with one /admin/ prefix."""
    for rule in app.url_map.iter_rules():
        is_admin = rule.endpoint.startswith("admin.") or rule.endpoint == "admin_root"
        assert rule.rule.startswith("/admin") == is_admin, rule.rule
