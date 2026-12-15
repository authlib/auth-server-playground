import importlib
import json
import sys

import httpx2
import pytest
import sentry_sdk
from flask_webtest import TestApp
from sentry_sdk.transport import Transport
from sqlalchemy import text

from auth_server_playground import sentry
from auth_server_playground.models import db

DSN = "https://key@sentry.invalid/1"


class MemoryTransport(Transport):
    """Keep the reports instead of sending them."""

    def __init__(self):
        super().__init__()
        self.envelopes = []

    def capture_envelope(self, envelope):
        self.envelopes.append(envelope)


@pytest.fixture
def sentry_client(monkeypatch):
    """Return the getter of the Sentry client, and remove the client after the test."""
    monkeypatch.setenv("SENTRY_AGENT_HINTS", "0")
    monkeypatch.delenv("SENTRY_RELEASE", raising=False)
    yield sentry_sdk.get_client
    sentry_sdk.get_client().close()
    sentry_sdk.get_global_scope().set_client(None)


def test_sentry_is_off_without_dsn(sentry_client, make_app):
    make_app()
    assert not sentry_client().is_active()


def test_sentry_default_release(monkeypatch, sentry_client, make_app):
    monkeypatch.setenv("SENTRY_DSN", DSN)
    make_app()
    version = importlib.metadata.version("auth-server-playground")
    assert sentry_client().options["release"] == f"auth-server-playground@{version}"


def test_sentry_release_from_the_environment(monkeypatch, sentry_client, make_app):
    monkeypatch.setenv("SENTRY_DSN", DSN)
    monkeypatch.setenv("SENTRY_RELEASE", "custom")
    make_app()
    assert sentry_client().options["release"] == "custom"


def test_sentry_reports_hold_no_secret(monkeypatch, sentry_client, make_app):
    """A server error is reported without the values of the request and of the SQL query."""
    monkeypatch.setenv("SENTRY_DSN", DSN)
    app = make_app(TESTING=False)
    transport = sentry_client().transport = MemoryTransport()
    with app.app_context():
        db.session.execute(text("DROP TABLE token"))
        db.session.commit()

    TestApp(app).post(
        "/oauth/userinfo?hint=hidden-query",
        {"access_token": "hidden-token"},
        headers={
            "Cookie": "session=hidden-cookie",
            "Referer": "https://client.test/?code=hidden-referer",
        },
        status=500,
    )

    (envelope,) = transport.envelopes
    report = json.dumps(envelope.get_event())
    assert "OperationalError" in report
    assert "/oauth/userinfo" in report
    assert "hidden-" not in report


def test_sentry_ignores_the_sampling_of_the_client(
    monkeypatch, sentry_client, make_app
):
    """A client cannot make the server send performance traces."""
    monkeypatch.setenv("SENTRY_DSN", DSN)
    app = make_app()
    transport = sentry_client().transport = MemoryTransport()

    TestApp(app).get(
        "/oauth/jwks",
        headers={"sentry-trace": "0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-1"},
    )

    sentry_client().flush()
    assert transport.envelopes == []


def test_sentry_adds_no_header_to_outbound_requests(
    monkeypatch, sentry_client, make_app
):
    """The clients do not receive the tracing headers of Sentry."""
    monkeypatch.setenv("SENTRY_DSN", DSN)
    make_app()
    requests = []

    def answer(request):
        requests.append(request)
        return httpx2.Response(200)

    with httpx2.Client(transport=httpx2.MockTransport(answer)) as client:
        client.get("https://client.test/jwks.json")

    (request,) = requests
    assert "sentry-trace" not in request.headers
    assert "baggage" not in request.headers


def test_sentry_dsn_without_the_extra(monkeypatch):
    """The server does not start without the reports that its configuration asks for."""
    monkeypatch.setenv("SENTRY_DSN", DSN)
    monkeypatch.setitem(sys.modules, "sentry_sdk", None)
    importlib.reload(sentry)
    try:
        with pytest.raises(RuntimeError, match="sentry extra"):
            sentry.setup_sentry()
    finally:
        monkeypatch.undo()
        importlib.reload(sentry)
