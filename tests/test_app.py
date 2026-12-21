import logging
import sqlite3

import pytest
from sqlalchemy import delete
from sqlalchemy import func
from sqlalchemy import select
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.exc import OperationalError

from auth_server_playground import store
from auth_server_playground.models import Persona
from auth_server_playground.models import Settings
from auth_server_playground.models import db
from auth_server_playground.models import set_sqlite_pragmas
from auth_server_playground.store import init_database


@pytest.fixture
def app_logger():
    """Return the application logger, and restore its level after the test."""
    logger = logging.getLogger("auth_server_playground")
    level = logger.level
    yield logger
    logger.setLevel(level)


def test_info_logs_are_shown(app_logger, make_app):
    app_logger.setLevel(logging.NOTSET)
    make_app()
    assert logging.getLogger("auth_server_playground.backchannel").isEnabledFor(
        logging.INFO
    )


def test_debug_log_level_is_kept(app_logger, make_app):
    app_logger.setLevel(logging.NOTSET)
    make_app(DEBUG=True)
    assert app_logger.level == logging.DEBUG


def test_configured_log_level_is_kept(app_logger, make_app):
    app_logger.setLevel(logging.ERROR)
    make_app()
    assert app_logger.level == logging.ERROR


def test_secret_key_from_the_environment(monkeypatch, make_app):
    monkeypatch.setenv("SECRET_KEY", "from-env")
    assert make_app().config["SECRET_KEY"] == "from-env"


def test_generated_secret_key_is_shared(monkeypatch, tmp_path, make_app):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    database = f"sqlite:///{tmp_path}/db.sqlite"
    first = make_app(database)
    second = make_app(database)
    assert first.config["SECRET_KEY"]
    assert first.config["SECRET_KEY"] == second.config["SECRET_KEY"]


def sqlite_pragmas(app):
    """Return the journal mode, the synchronous level and the busy timeout."""
    with app.app_context():
        return tuple(
            db.session.execute(text(f"PRAGMA {name}")).scalar()
            for name in ("journal_mode", "synchronous", "busy_timeout")
        )


def test_sqlite_file_uses_wal(tmp_path, make_app):
    """Readers do not wait for a slow write."""
    app = make_app(f"sqlite:///{tmp_path}/db.sqlite")
    assert sqlite_pragmas(app) == ("wal", 1, 30000)


def test_sqlite_in_memory_keeps_its_journal(make_app):
    assert sqlite_pragmas(make_app())[0] == "memory"


def test_sqlite_without_wal_keeps_full_sync():
    """Outside WAL, NORMAL could corrupt the file after a power loss."""
    connection = sqlite3.connect(":memory:")
    set_sqlite_pragmas(connection, None)
    assert connection.execute("PRAGMA synchronous").fetchone() == (2,)
    connection.close()


def test_default_personas_are_created_once(tmp_path, make_app):
    database = f"sqlite:///{tmp_path}/db.sqlite"
    make_app(database)
    app = make_app(database)
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(Persona)) == 2


@pytest.mark.parametrize("lost_races", [1, 3])
def test_tables_created_by_another_worker(monkeypatch, make_app, lost_races):
    """Another worker may create several tables between the check and the creation."""
    calls = []
    create_all = db.create_all

    def flaky_create_all(*args, **kwargs):
        calls.append(1)
        if len(calls) <= lost_races:
            raise OperationalError("CREATE TABLE", {}, Exception("table exists"))

        return create_all(*args, **kwargs)

    monkeypatch.setattr(db, "create_all", flaky_create_all)
    make_app()
    assert len(calls) == lost_races + 1


def test_tables_that_cannot_be_created(monkeypatch, make_app):
    """An error that does not come from another worker stops the server."""

    def broken_create_all():
        raise OperationalError("CREATE TABLE", {}, Exception("disk is full"))

    monkeypatch.setattr(db, "create_all", broken_create_all)
    with pytest.raises(OperationalError, match="disk is full"):
        make_app()


def test_missing_settings_with_existing_personas(tmp_path, make_app):
    database = f"sqlite:///{tmp_path}/db.sqlite"
    app = make_app(database)
    with app.app_context():
        db.session.execute(delete(Settings))
        db.session.commit()

    with pytest.raises(IntegrityError):
        init_database(app)


def test_another_worker_creates_the_settings(app, monkeypatch):
    real = store.stored_settings
    calls = []

    def stored_settings():
        # The first check runs before the other worker commits.
        calls.append(1)
        return None if len(calls) == 1 else real()

    monkeypatch.setattr(store, "stored_settings", stored_settings)
    with app.app_context():
        key = db.session.scalars(select(Settings)).one().secret_key

    assert init_database(app) == key
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(Persona)) == 2
