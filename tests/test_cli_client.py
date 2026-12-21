import json

import pytest
from sqlalchemy import select

from auth_server_playground.models import Client
from auth_server_playground.models import db
from tests.conftest import make_client
from tests.utils import REDIRECT_URI

SECTOR_URI = "https://sector.test/uris.json"


@pytest.fixture
def client_id(cli_app):
    return make_client(
        cli_app,
        client_id="demo",
        client_secret="demo-secret",
        metadata={
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )["client_id"]


def metadata(app, client_id="demo"):
    with app.app_context():
        return (
            db.session.scalars(select(Client).filter_by(client_id=client_id))
            .one()
            .client_metadata
        )


def client_ids(app):
    with app.app_context():
        return {client.client_id for client in db.session.scalars(select(Client))}


def test_create_with_the_defaults(invoke, cli_app):
    result = invoke("client", "create", "--redirect-uris", REDIRECT_URI)
    assert result.exit_code == 0, result.stderr
    client = json.loads(result.stdout)
    assert client["client_secret"]
    assert metadata(cli_app, client["client_id"]) == {
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_basic",
    }


def test_create_with_an_id(invoke, cli_app):
    arguments = ("client", "create", "--client-id", "mine")
    assert invoke(*arguments).exit_code == 0
    result = invoke(*arguments)
    assert result.exit_code == 2
    assert "--client-id: A client already uses this ID." in result.stderr
    result = invoke("client", "create", "--client-id", "not valid")
    assert result.exit_code == 2
    assert "--client-id: " in result.stderr
    assert client_ids(cli_app) == {"mine"}


def test_list_and_show(invoke, client_id):
    assert json.loads(invoke("client", "list").stdout) == [
        {"client_id": "demo", "client_name": "Test client", "dynamic": False}
    ]
    shown = json.loads(invoke("client", "show", "demo").stdout)
    assert shown["client_secret"] == "demo-secret"
    assert shown["client_metadata"]["client_name"] == "Test client"


def test_set(invoke, cli_app, client_id):
    before = metadata(cli_app)
    result = invoke(
        "client",
        "set",
        "demo",
        "--client-name",
        "",
        "--scope",
        "openid profile",
        "--default-max-age",
        "0",
        "--contacts",
        "a@example.org",
        "--contacts",
        "b@example.org",
        "--require-signed-request-object",
    )
    assert result.exit_code == 0, result.stderr
    del before["client_name"]
    assert metadata(cli_app) == {
        **before,
        "scope": "openid profile",
        "default_max_age": 0,
        "contacts": ["a@example.org", "b@example.org"],
        "require_signed_request_object": True,
    }


def test_cleared_values_are_removed(invoke, cli_app, client_id):
    before = metadata(cli_app)
    invoke(
        "client",
        "set",
        "demo",
        "--request-uris",
        "https://client.test/request",
        "--require-signed-request-object",
    )
    invoke(
        "client",
        "set",
        "demo",
        "--request-uris",
        "",
        "--no-require-signed-request-object",
    )
    assert metadata(cli_app) == before


def test_response_types_in_any_order(invoke, cli_app, client_id):
    invoke(
        "server",
        "set",
        "--grant-types-supported",
        "authorization_code",
        "--grant-types-supported",
        "implicit",
        "--response-types-supported",
        "code id_token",
    )
    result = invoke(
        "client",
        "set",
        "demo",
        "--grant-types",
        "authorization_code",
        "--grant-types",
        "implicit",
        "--response-types",
        "id_token code",
    )
    assert result.exit_code == 0, result.stderr
    assert metadata(cli_app)["response_types"] == ["code id_token"]


def test_all_the_refused_values_are_shown(invoke, cli_app, client_id):
    before = metadata(cli_app)
    result = invoke(
        "client", "set", "demo", "--client-uri", "nope", "--subject-type", "pairwise"
    )
    assert result.exit_code == 2
    assert "--client-uri: Use an http or https URL, " in result.stderr
    assert "--subject-type: Accepted values: public." in result.stderr
    assert metadata(cli_app) == before


def test_openid_connect_options_need_openid_connect(invoke, client_id):
    invoke("server", "set", "--scopes-supported", "profile")
    result = invoke("client", "set", "demo", "--default-max-age", "60")
    assert result.exit_code == 2
    assert "--default-max-age: Needs OpenID Connect" in result.stderr


def test_jwks(invoke, cli_app, client_id, tmp_path, rsa_pool):
    public = {key: rsa_pool[0][key] for key in ("kty", "n", "e")}
    path = tmp_path / "jwks.json"
    path.write_text(json.dumps({"keys": [public]}))
    arguments = ("client", "set", "demo", "--jwks")
    assert invoke(*arguments, str(path)).exit_code == 0
    assert metadata(cli_app)["jwks"] == {"keys": [public]}
    assert invoke(*arguments, "").exit_code == 0
    assert "jwks" not in metadata(cli_app)
    assert invoke(*arguments, "-", input=path.read_text()).exit_code == 0
    assert metadata(cli_app)["jwks"] == {"keys": [public]}


@pytest.mark.parametrize("content", ["not json", "[]"])
def test_wrong_jwks_file(invoke, client_id, tmp_path, content):
    path = tmp_path / "jwks.json"
    path.write_text(content)
    assert invoke("client", "set", "demo", "--jwks", str(path)).exit_code == 2


def test_missing_jwks_file(invoke, client_id):
    assert invoke("client", "set", "demo", "--jwks", "missing.json").exit_code == 2


def test_sector_identifier(invoke, cli_app, client_id, monkeypatch):
    listed = []
    monkeypatch.setattr(
        "auth_server_playground.client_metadata.fetch",
        lambda uri, allow_private_addresses: json.dumps(listed),
    )
    arguments = ("client", "set", "demo", "--sector-identifier-uri", SECTOR_URI)
    result = invoke(*arguments)
    assert result.exit_code == 2
    assert "--sector-identifier-uri: the document does not list" in result.stderr
    listed.append(REDIRECT_URI)
    assert invoke(*arguments).exit_code == 0
    assert metadata(cli_app)["sector_identifier_uri"] == SECTOR_URI


def test_regenerate_secret(invoke, client_id):
    result = invoke("client", "regenerate-secret", "demo")
    assert json.loads(result.stdout)["client_secret"] != "demo-secret"
    invoke("client", "set", "demo", "--token-endpoint-auth-method", "none")
    result = invoke("client", "regenerate-secret", "demo")
    assert result.exit_code == 1
    assert "no secret" in result.stderr


def test_delete_checks_every_id_first(invoke, cli_app, client_id):
    result = invoke("client", "delete", "demo", "unknown", "--yes")
    assert result.exit_code == 1
    assert "unknown" in result.stderr
    assert client_ids(cli_app) == {"demo"}
    assert invoke("client", "delete", "demo").exit_code == 1
    assert client_ids(cli_app) == {"demo"}
    assert invoke("client", "delete", "demo", "demo", "--yes").exit_code == 0
    assert client_ids(cli_app) == set()


def test_delete_dynamic(invoke, cli_app, client_id):
    assert "No dynamic client" in invoke("client", "delete-dynamic").stderr
    make_client(
        cli_app,
        client_id="dynamic",
        client_secret="",
        metadata={},
        registration_access_token="token",
    )
    assert invoke("client", "delete-dynamic").exit_code == 1
    assert client_ids(cli_app) == {"demo", "dynamic"}
    assert invoke("client", "delete-dynamic", "--yes").exit_code == 0
    assert client_ids(cli_app) == {"demo"}


def test_id_that_starts_with_a_dash(invoke, cli_app):
    assert invoke("client", "create", "--client-id", "-dash").exit_code == 0
    assert invoke("client", "delete", "--yes", "--", "-dash").exit_code == 0
    assert client_ids(cli_app) == set()


def test_surrounding_spaces_are_removed(invoke, cli_app):
    arguments = ("client", "create", "--client-id", " spaces ", "--redirect-uris")
    assert invoke(*arguments, f"{REDIRECT_URI}\r").exit_code == 0
    assert metadata(cli_app, "spaces")["redirect_uris"] == [REDIRECT_URI]
