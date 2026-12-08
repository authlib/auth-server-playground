from auth_server_playground import cli
from auth_server_playground.models import db


def test_run(monkeypatch, tmp_path):
    calls = {}

    def run(app, **kwargs):
        calls.update(kwargs)
        with app.app_context():
            db.engine.dispose()

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("FLASK_RUN_PORT=5001\n")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/db.sqlite")
    monkeypatch.delenv("FLASK_RUN_HOST", raising=False)
    # monkeypatch undoes nothing for an absent variable. Set it first, so that
    # the value of .env is removed after the test.
    monkeypatch.setenv("FLASK_RUN_PORT", "")
    monkeypatch.delenv("FLASK_RUN_PORT")
    monkeypatch.setenv("FLASK_DEBUG", "1")
    monkeypatch.setattr("flask.Flask.run", run)
    cli.run()
    assert calls == {"host": "127.0.0.1", "port": 5001, "debug": True}
