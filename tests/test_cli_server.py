import json

from auth_server_playground.store import current_document


def document(app):
    with app.app_context():
        return current_document()


def test_show(invoke, cli_app):
    result = invoke("server", "show")
    shown = json.loads(result.stdout)
    stored = document(cli_app)
    del stored["settings"]["pairwise_salt"]
    assert shown == stored


def test_set_changes_only_the_given_values(invoke, cli_app):
    before = document(cli_app)
    result = invoke(
        "server",
        "set",
        "--subject-types-supported",
        "public",
        "--subject-types-supported",
        "pairwise",
        "--no-revocation-enabled",
        "--pkce-required",
        "public",
        "--access-token-lifetime",
        "60",
    )
    assert result.exit_code == 0, result.stderr
    before["metadata"]["subject_types_supported"] = ["public", "pairwise"]
    before["settings"]["revocation_enabled"] = False
    before["settings"]["pkce_required"] = "public"
    before["settings"]["access_token_lifetime"] = 60
    assert document(cli_app) == before


def test_empty_value_clears(invoke, cli_app):
    invoke("server", "set", "--issuer", "https://issuer.test")
    assert document(cli_app)["metadata"]["issuer"] == "https://issuer.test"
    invoke(
        "server", "set", "--issuer", "", "--userinfo-signing-alg-values-supported", ""
    )
    metadata = document(cli_app)["metadata"]
    assert metadata["issuer"] is None
    assert metadata["userinfo_signing_alg_values_supported"] == []


def test_set_without_option(invoke):
    result = invoke("server", "set")
    assert result.exit_code == 2
    assert "at least one option" in result.stderr


def test_empty_value_among_others(invoke):
    result = invoke(
        "server", "set", "--scopes-supported", "openid", "--scopes-supported", ""
    )
    assert result.exit_code == 2
    assert "--scopes-supported" in result.stderr


def test_all_the_refused_values_are_shown(invoke, cli_app):
    before = document(cli_app)
    result = invoke(
        "server",
        "set",
        "--subject-types-supported",
        "",
        "--access-token-lifetime",
        "0",
        "--id-token-lifetime",
        "",
    )
    assert result.exit_code == 2
    assert "--subject-types-supported: At least one subject type." in result.stderr
    assert "--access-token-lifetime: " in result.stderr
    assert "--id-token-lifetime: " in result.stderr
    assert result.stdout == ""
    assert document(cli_app) == before


def test_number_option_refuses_a_text(invoke):
    result = invoke("server", "set", "--access-token-lifetime", "long")
    assert result.exit_code == 2
    assert "'long' is not a number" in result.stderr


def test_invalid_scope(invoke):
    result = invoke("server", "set", "--scopes-supported", 'a"b')
    assert result.exit_code == 2
    assert "--scopes-supported: Invalid scopes" in result.stderr


def test_issuer_error_is_shown_once(invoke):
    result = invoke("server", "set", "--issuer", "http://issuer.test")
    assert result.exit_code == 2
    assert result.stderr.count("--issuer: ") == 1
    assert "token_endpoint:" not in result.stderr


def test_token_mode_gets_a_token(invoke, cli_app):
    invoke("server", "set", "--registration", "token")
    assert document(cli_app)["settings"]["initial_access_token"]


def test_renew_initial_access_token(invoke, cli_app):
    result = invoke("server", "renew-initial-access-token")
    token = json.loads(result.stdout)["initial_access_token"]
    assert document(cli_app)["settings"]["initial_access_token"] == token


def test_reset(invoke, cli_app):
    before = document(cli_app)
    invoke("server", "set", "--access-token-lifetime", "60")
    assert invoke("server", "reset", "--yes").exit_code == 0
    assert document(cli_app) == before


def test_reset_needs_a_confirmation(invoke, cli_app, terminal):
    invoke("server", "set", "--access-token-lifetime", "60")
    assert invoke("server", "reset", input="n\n").exit_code == 1
    assert document(cli_app)["settings"]["access_token_lifetime"] == 60
    assert invoke("server", "reset", input="y\n").exit_code == 0
    assert document(cli_app)["settings"]["access_token_lifetime"] == 3600


def test_reset_without_a_terminal(invoke, cli_app):
    invoke("server", "set", "--access-token-lifetime", "60")
    result = invoke("server", "reset", input="y\n")
    assert result.exit_code == 1
    assert "--yes" in result.stderr
    assert document(cli_app)["settings"]["access_token_lifetime"] == 60
