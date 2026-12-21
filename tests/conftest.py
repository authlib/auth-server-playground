import itertools
import time
from types import SimpleNamespace
from urllib.parse import parse_qsl

import httpx2
import pytest
from click.testing import CliRunner
from flask_webtest import TestApp
from joserfc.jwk import RSAKey
from sqlalchemy import select

from auth_server_playground import create_app
from auth_server_playground import keys
from auth_server_playground import outbound
from auth_server_playground.cli import main
from auth_server_playground.models import Client
from auth_server_playground.models import Persona
from auth_server_playground.models import db
from auth_server_playground.personas import COMPLETE_SUB
from auth_server_playground.personas import MINIMAL_SUB
from auth_server_playground.settings import RESPONSE_TYPES
from auth_server_playground.store import current_document
from auth_server_playground.store import save_document
from tests.utils import REDIRECT_URI
from tests.utils import select_persona

#: The key generators of the application, before the tests replace the RSA ones.
REAL_GENERATORS = dict(keys.GENERATORS)


@pytest.fixture(scope="session")
def rsa_pool():
    """Eight RSA keys. A test never generates eight RSA keys in one database."""
    return [RSAKey.generate_key(2048).as_dict(private=True) for _ in range(8)]


@pytest.fixture(autouse=True)
def fast_rsa_keys(monkeypatch, rsa_pool):
    """Reuse the pool instead of generating RSA keys."""
    pool = itertools.cycle(rsa_pool)

    def generate(parameters):
        return RSAKey.import_key(next(pool), parameters=parameters)

    monkeypatch.setitem(keys.GENERATORS, "RS256", generate)
    monkeypatch.setitem(keys.GENERATORS, "PS256", generate)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    """Ignore the variables of a development shell. Tests set them when they need them."""
    monkeypatch.delenv("AUTHLIB_INSECURE_TRANSPORT", raising=False)
    monkeypatch.delenv("FLASK_DEBUG", raising=False)
    monkeypatch.delenv("SENTRY_DSN", raising=False)


@pytest.fixture
def proxy_fix():
    """Return whether the application runs behind a reverse proxy."""
    return False


@pytest.fixture
def insecure_transport():
    """Return whether Authlib accepts plain HTTP requests."""
    return True


@pytest.fixture
def make_app(monkeypatch, proxy_fix, insecure_transport):
    """Create applications, and close their database at the end of the test."""
    monkeypatch.setenv("PROXY_FIX", str(proxy_fix))
    if insecure_transport:
        monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "1")
    else:
        monkeypatch.delenv("AUTHLIB_INSECURE_TRANSPORT", raising=False)

    apps = []

    def make(database="sqlite://", **config):
        app = create_app(
            {"TESTING": True, "SQLALCHEMY_DATABASE_URI": database, **config}
        )
        apps.append(app)
        return app

    yield make

    for app in apps:
        with app.app_context():
            db.engine.dispose()


@pytest.fixture
def app(make_app):
    return make_app(SECRET_KEY="test-secret-key")


@pytest.fixture
def testapp(app):
    return TestApp(app)


@pytest.fixture
def configure(app):
    """Change the server configuration, as the admin page would."""

    def configure(metadata=None, settings=None):
        with app.app_context():
            document = current_document()
            document["metadata"].update(metadata or {})
            document["settings"].update(settings or {})
            save_document(document)

    return configure


@pytest.fixture
def oidc_flows(configure):
    """Enable the implicit and hybrid flows, off by default per RFC 9700."""
    configure(
        metadata={
            "grant_types_supported": [
                "authorization_code",
                "implicit",
                "client_credentials",
                "refresh_token",
            ],
            "response_types_supported": list(RESPONSE_TYPES),
        }
    )


@pytest.fixture
def implicit_client(app, oidc_flows):
    """Public client of the OpenID Connect implicit flow."""
    return make_client(
        app,
        client_id="implicit-client",
        client_secret="",
        metadata={
            "scope": "openid profile email",
            "grant_types": ["implicit"],
            "response_types": ["id_token", "id_token token"],
            "token_endpoint_auth_method": "none",
        },
    )


@pytest.fixture
def hybrid_client(app, oidc_flows):
    """Confidential client of the hybrid flow."""
    return make_client(
        app,
        client_id="hybrid-client",
        client_secret="hybrid-secret",
        metadata={
            "scope": "openid profile",
            "grant_types": ["authorization_code", "implicit"],
            "response_types": ["code id_token", "code token", "code id_token token"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )


@pytest.fixture
def legacy_grants(configure):
    """Enable the implicit and password grants, off by default per RFC 9700."""
    configure(
        metadata={
            "grant_types_supported": [
                "authorization_code",
                "implicit",
                "password",
                "client_credentials",
                "refresh_token",
            ],
            "response_types_supported": ["code", "token"],
        }
    )


@pytest.fixture
def pairwise_server(configure):
    configure(metadata={"subject_types_supported": ["public", "pairwise"]})


def persona_dict(persona):
    return {
        "id": persona.id,
        "sub": persona.sub,
        "preferred_username": persona.preferred_username,
    }


@pytest.fixture
def persona(app):
    """Return the complete default persona."""
    with app.app_context():
        return persona_dict(
            db.session.scalars(select(Persona).filter_by(sub=COMPLETE_SUB)).one()
        )


@pytest.fixture
def other_persona(app):
    """Return the minimal default persona."""
    with app.app_context():
        return persona_dict(
            db.session.scalars(select(Persona).filter_by(sub=MINIMAL_SUB)).one()
        )


@pytest.fixture
def logged_in(testapp, persona, monkeypatch):
    """Select the persona in the test application session, one minute ago."""
    login_time = time.time() - 60
    with monkeypatch.context() as patch:
        patch.setattr(time, "time", lambda: login_time)
        select_persona(testapp, persona)

    return testapp


def make_client(
    app, *, client_id, client_secret, metadata, registration_access_token=None
):
    with app.app_context():
        client = Client(
            client_id=client_id,
            client_secret=client_secret,
            client_id_issued_at=int(time.time()),
            registration_access_token=registration_access_token,
        )
        client.set_client_metadata(
            {
                "client_name": "Test client",
                "redirect_uris": [REDIRECT_URI],
                "scope": "profile",
                **metadata,
            }
        )
        db.session.add(client)
        db.session.commit()

    return {"client_id": client_id, "client_secret": client_secret}


@pytest.fixture
def dynamic_client(app):
    """Return a client that registered itself."""
    return make_client(
        app,
        client_id="dynamic-client",
        client_secret="dynamic-secret",
        registration_access_token="dynamic-registration-token",
        metadata={
            "grant_types": ["client_credentials"],
            "response_types": [],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )


@pytest.fixture
def client(app):
    """Confidential client for every grant except the implicit one."""
    return make_client(
        app,
        client_id="confidential-client",
        client_secret="confidential-secret",
        metadata={
            "scope": "openid profile",
            "grant_types": [
                "authorization_code",
                "password",
                "client_credentials",
                "refresh_token",
            ],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    )


@pytest.fixture
def public_client(app):
    """Public client, without a secret."""
    return make_client(
        app,
        client_id="public-client",
        client_secret="",
        metadata={
            "grant_types": ["authorization_code", "implicit"],
            "response_types": ["code", "token"],
            "token_endpoint_auth_method": "none",
        },
    )


@pytest.fixture
def outbound_urls(monkeypatch):
    """Answer the outbound requests from a dict of URL to response.

    Build each response with content=bytes. The bodies of the POST requests
    go in posted, with their URL.
    """
    urls = SimpleNamespace(responses={}, requested=[], posted=[])

    def handle(request):
        url = str(request.url)
        urls.requested.append(url)
        if request.method == "POST":
            urls.posted.append((url, dict(parse_qsl(request.content.decode()))))

        stored = urls.responses.get(url)
        if stored is None:
            return httpx2.Response(404)

        # MockTransport returns responses as they are, and a Response built
        # with content is already read: iter_raw would fail.
        return httpx2.Response(
            stored.status_code,
            headers=stored.headers,
            stream=httpx2.ByteStream(stored.content),
        )

    monkeypatch.setattr(
        outbound,
        "make_transport",
        lambda allow_private_addresses: httpx2.MockTransport(handle),
    )
    return urls


@pytest.fixture
def cli_database(monkeypatch, tmp_path):
    """Give the command line its own database file, in an empty directory."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/db.sqlite")
    monkeypatch.delenv("INITIAL_SNAPSHOT", raising=False)
    return tmp_path / "db.sqlite"


@pytest.fixture
def cli_app(make_app, cli_database):
    """Return an application on the database of the command line."""
    return make_app(f"sqlite:///{cli_database}", SECRET_KEY="test-secret-key")


@pytest.fixture
def invoke(cli_database):
    """Run a command, and return its result."""

    def invoke(*args, input=None):
        return CliRunner().invoke(main, args, input=input, catch_exceptions=False)

    return invoke


@pytest.fixture
def terminal(monkeypatch):
    """Let the commands ask for a confirmation."""
    monkeypatch.setattr("auth_server_playground.cli.options.is_terminal", lambda: True)
