import json

from auth_server_playground.keys import all_keys


def keys(app):
    with app.app_context():
        return [(key.kid, key.alg, key.active) for key in all_keys()]


def test_list_shows_no_private_key(invoke, cli_app):
    [(kid, alg, active)] = keys(cli_app)
    [shown] = json.loads(invoke("key", "list").stdout)
    assert set(shown) == {"kid", "alg", "created_at", "active"}
    assert (shown["kid"], shown["alg"], shown["active"]) == (kid, alg, active)


def test_rotate_every_enabled_algorithm(invoke, cli_app):
    [(old, *_)] = keys(cli_app)
    [new] = json.loads(invoke("key", "rotate").stdout)
    assert new["alg"] == "RS256"
    assert set(keys(cli_app)) == {(old, "RS256", False), (new["kid"], "RS256", True)}


def test_rotate_one_algorithm(invoke, cli_app):
    assert invoke("key", "rotate", "RS256", "RS256").exit_code == 0
    assert len(keys(cli_app)) == 2


def test_rotate_an_algorithm_that_is_not_enabled(invoke, cli_app):
    result = invoke("key", "rotate", "RS256", "ES256")
    assert result.exit_code == 2
    assert "ES256" in result.stderr
    assert len(keys(cli_app)) == 1


def test_delete(invoke, cli_app):
    [(old, *_)] = keys(cli_app)
    invoke("key", "rotate")
    assert invoke("key", "delete", old).exit_code == 1
    assert len(keys(cli_app)) == 2
    assert invoke("key", "delete", old, "--yes").exit_code == 0
    assert old not in [kid for kid, *_ in keys(cli_app)]


def test_delete_the_active_key(invoke, cli_app):
    [(kid, *_)] = keys(cli_app)
    result = invoke("key", "delete", kid, "--yes")
    assert result.exit_code == 1
    assert "active" in result.stderr
    assert len(keys(cli_app)) == 1


def test_delete_an_unknown_key(invoke):
    result = invoke("key", "delete", "unknown", "--yes")
    assert result.exit_code == 1
    assert "unknown" in result.stderr
