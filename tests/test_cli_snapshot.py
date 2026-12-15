import json
import stat

from auth_server_playground.snapshot import export_snapshot


def stored(app):
    with app.app_context():
        return export_snapshot()


def test_export_to_the_standard_output(invoke, cli_app):
    assert json.loads(invoke("snapshot", "export").stdout) == stored(cli_app)


def test_export_to_a_file_then_import(invoke, cli_app, tmp_path):
    before = stored(cli_app)
    path = tmp_path / "snapshot.json"
    result = invoke("snapshot", "export", str(path))
    assert result.stdout == ""
    assert json.loads(path.read_text()) == before
    invoke("server", "set", "--access-token-lifetime", "60")
    assert invoke("snapshot", "import", str(path)).exit_code == 1
    assert stored(cli_app) != before
    assert invoke("snapshot", "import", str(path), "--yes").exit_code == 0
    assert stored(cli_app) == before


def test_import_from_the_standard_input(invoke, cli_app):
    snapshot = stored(cli_app)
    snapshot["personas"] = []
    content = json.dumps(snapshot)
    assert invoke("snapshot", "import", "-", input=content).exit_code == 1
    assert invoke("snapshot", "import", "-", "--yes", input=content).exit_code == 0
    assert stored(cli_app)["personas"] == []


def test_import_errors(invoke, cli_app, tmp_path):
    before = stored(cli_app)
    path = tmp_path / "wrong.json"
    for content in ("not json", "{}"):
        path.write_text(content)
        result = invoke("snapshot", "import", str(path), "--yes")
        assert result.exit_code == 1
        assert "cannot be imported" in result.stderr

    assert invoke("snapshot", "import", "missing.json", "--yes").exit_code == 1
    assert stored(cli_app) == before


def test_standard_input_never_asks(invoke, terminal):
    """The snapshot is on the standard input, so it cannot hold the answer."""
    result = invoke("snapshot", "import", "-", input="y\n")
    assert result.exit_code == 1
    assert "--yes" in result.stderr


def test_export_to_a_wrong_path(invoke):
    result = invoke("snapshot", "export", "missing/snapshot.json")
    assert result.exit_code == 1
    assert "missing/snapshot.json" in result.stderr


def test_export_of_a_lone_surrogate(invoke, cli_app, tmp_path):
    result = invoke("persona", "create", "--extra-claims", '{"a": "\\ud800é"}')
    assert result.exit_code == 0
    assert json.loads(result.stdout)["claims"]["a"] == "\ud800é"
    path = tmp_path / "snapshot.json"
    assert invoke("snapshot", "export", str(path)).exit_code == 0
    assert json.loads(path.read_text()) == stored(cli_app)


def test_exported_file_is_private(invoke, tmp_path):
    path = tmp_path / "snapshot.json"
    invoke("snapshot", "export", str(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
