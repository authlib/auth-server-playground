import datetime
import re
import secrets
import time

from authlib.integrations.sqla_oauth2 import OAuth2AuthorizationCodeMixin
from authlib.integrations.sqla_oauth2 import OAuth2ClientMixin
from authlib.integrations.sqla_oauth2 import OAuth2TokenMixin
from authlib.oauth2.rfc6749.util import scope_to_list
from flask import url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event

from .settings import SECRET_AUTH_METHODS

db = SQLAlchemy()


def setup_sqlite(app):
    """Let the readers of a SQLite file work while a slow write runs."""
    with app.app_context():
        engine = db.engine

    if engine.dialect.name != "sqlite" or not engine.url.database:
        return

    event.listen(engine, "connect", set_sqlite_pragmas)


def set_sqlite_pragmas(connection, record):
    """Wait 30 s for another writer, use WAL, and in WAL sync at checkpoints only."""
    cursor = connection.cursor()
    cursor.execute("PRAGMA busy_timeout=30000")
    (journal_mode,) = cursor.execute("PRAGMA journal_mode=WAL").fetchone()
    # Outside WAL, synchronous=NORMAL can corrupt the file after a power loss.
    if journal_mode == "wal":
        cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.close()


#: The id of the single row of the settings table.
SETTINGS_ID = 1


class Settings(db.Model):
    __tablename__ = "settings"

    id = db.Column(db.Integer, primary_key=True)
    document = db.Column(db.JSON, nullable=False)
    revision = db.Column(db.Integer, nullable=False, default=1)
    secret_key = db.Column(db.String(64), nullable=False)


class SigningKey(db.Model):
    """A private key that signs the ID tokens and the UserInfo responses."""

    __tablename__ = "signing_key"

    kid = db.Column(db.String(64), primary_key=True)
    alg = db.Column(db.String(16), nullable=False)
    jwk = db.Column(db.JSON, nullable=False)
    created_at = db.Column(db.Integer, nullable=False)
    active = db.Column(db.Boolean, nullable=False)

    @property
    def created(self):
        return datetime.datetime.fromtimestamp(self.created_at, datetime.UTC)


class Persona(db.Model):
    __tablename__ = "persona"
    # SQLite reuses the id of a deleted row without it. A browser session
    # that still holds that id would then act as another persona.
    __table_args__ = {"sqlite_autoincrement": True}

    id = db.Column(db.Integer, primary_key=True)
    sub = db.Column(db.String(255), unique=True, nullable=False)
    claims = db.Column(db.JSON, nullable=False, default=dict)
    picture_svg = db.Column(db.Text)

    codes = db.relationship(
        "AuthorizationCode", back_populates="persona", cascade="all, delete-orphan"
    )
    tokens = db.relationship(
        "Token", back_populates="persona", cascade="all, delete-orphan"
    )
    consents = db.relationship(
        "Consent", back_populates="persona", cascade="all, delete-orphan"
    )

    def __str__(self):
        return self.claims.get("name") or self.preferred_username or self.sub

    @property
    def preferred_username(self):
        return self.claims.get("preferred_username")

    @property
    def picture_url(self):
        """Return the picture claim: the stored URL, else the generated avatar, if any."""
        if self.claims.get("picture"):
            return self.claims["picture"]

        if self.picture_svg:
            return url_for("oauth.persona_picture", persona_id=self.id, _external=True)

        return None


#: Characters that need no escaping in a URL path (RFC 3986 §2.3).
CLIENT_ID_PATTERN = re.compile(r"[A-Za-z0-9._~-]{1,48}")
RESERVED_CLIENT_IDS = ("new", ".", "..")


def is_valid_client_id(value):
    """Return whether the client_id can be a segment of the admin URLs."""
    return (
        isinstance(value, str)
        and CLIENT_ID_PATTERN.fullmatch(value) is not None
        and value not in RESERVED_CLIENT_IDS
    )


class Client(db.Model, OAuth2ClientMixin):
    __tablename__ = "client"

    id = db.Column(db.Integer, primary_key=True)
    #: Set for the clients that registered themselves (RFC 7591).
    registration_access_token = db.Column(db.String(255), unique=True)

    @property
    def is_dynamic(self):
        return self.registration_access_token is not None

    def check_endpoint_auth_method(self, method, endpoint):
        # Authlib checks the method for the token endpoint only. Per RFC 7009
        # §2.1, the revocation endpoint authenticates confidential clients too.
        return self.token_endpoint_auth_method == method

    def update_secret(self):
        """Give a secret to a client whose method needs one, and drop it otherwise."""
        if self.token_endpoint_auth_method not in SECRET_AUTH_METHODS:
            self.client_secret = ""
        elif not self.client_secret:
            self.client_secret = secrets.token_urlsafe(36)


class ClientAssertion(db.Model):
    """The jti of a client assertion, so that it is used only once (RFC 7523 §3)."""

    __tablename__ = "client_assertion"
    __table_args__ = (db.UniqueConstraint("client_id", "jti"),)

    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(48), nullable=False)
    jti = db.Column(db.Text, nullable=False)
    expires_at = db.Column(db.Integer, nullable=False)


class AuthorizationCode(db.Model, OAuth2AuthorizationCodeMixin):
    __tablename__ = "authorization_code"

    id = db.Column(db.Integer, primary_key=True)
    persona_id = db.Column(db.Integer, db.ForeignKey("persona.id"), nullable=False)
    persona = db.relationship("Persona", back_populates="codes")
    claims_request = db.Column(db.JSON)
    # The browser session of the code. Per Back-Channel §2.1, the ID tokens hold it.
    sid = db.Column(db.String(64))
    # The grant of the tokens that come from the code, at both endpoints in
    # the hybrid flow.
    grant_id = db.Column(db.String(48), nullable=False)

    def get_claims_request(self):
        return self.claims_request

    def get_sid(self):
        return self.sid


class Token(db.Model, OAuth2TokenMixin):
    __tablename__ = "token"

    id = db.Column(db.Integer, primary_key=True)
    # Tokens of the client credentials grant have no persona.
    persona_id = db.Column(db.Integer, db.ForeignKey("persona.id"))
    persona = db.relationship("Persona", back_populates="tokens")
    refresh_token_expires_at = db.Column(db.Integer)
    # The authorization code that the token comes from, if any.
    authorization_code = db.Column(db.String(120), index=True)
    # The tokens of one authorization share it: a refreshed token keeps it.
    grant_id = db.Column(db.String(48), index=True)
    # The claims parameter of the authorization request, if any.
    claims_request = db.Column(db.JSON)

    def get_client(self):
        return Client.query.filter_by(client_id=self.client_id).first()

    def is_refresh_token_active(self):
        if self.refresh_token_revoked_at:
            return False

        return self.refresh_token_expires_at >= time.time()


class Consent(db.Model):
    """The scopes that a persona granted to a client."""

    __tablename__ = "consent"
    __table_args__ = (db.UniqueConstraint("persona_id", "client_id"),)

    id = db.Column(db.Integer, primary_key=True)
    persona_id = db.Column(db.Integer, db.ForeignKey("persona.id"), nullable=False)
    client_id = db.Column(db.String(48), nullable=False)
    scope = db.Column(db.Text, nullable=False, default="")
    granted_at = db.Column(db.Integer, nullable=False)
    persona = db.relationship("Persona", back_populates="consents")

    def covers(self, scope):
        return set(scope_to_list(scope) or []) <= set(self.scope.split())
