import datetime
import re
import secrets
import time
from typing import Any

from authlib.integrations.sqla_oauth2 import OAuth2AuthorizationCodeMixin
from authlib.integrations.sqla_oauth2 import OAuth2ClientMixin
from authlib.integrations.sqla_oauth2 import OAuth2TokenMixin
from authlib.oauth2.rfc6749.util import scope_to_list
from flask import Flask
from flask import url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import JSON
from sqlalchemy import Boolean
from sqlalchemy import ForeignKey
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import Text
from sqlalchemy import UniqueConstraint
from sqlalchemy import event
from sqlalchemy import select
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column
from sqlalchemy.orm import relationship
from sqlalchemy.pool import ConnectionPoolEntry

from .settings import SECRET_AUTH_METHODS


class Base(DeclarativeBase):
    pass


db = SQLAlchemy(model_class=Base)


def setup_sqlite(app: Flask) -> None:
    """Let the readers of a SQLite file work while a slow write runs."""
    with app.app_context():
        engine = db.engine

    if engine.dialect.name != "sqlite" or not engine.url.database:
        return

    event.listen(engine, "connect", set_sqlite_pragmas)


def set_sqlite_pragmas(
    connection: DBAPIConnection, record: ConnectionPoolEntry
) -> None:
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


class Settings(Base):
    __tablename__ = "settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    document: Mapped[dict[str, Any]] = mapped_column(JSON)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    secret_key: Mapped[str] = mapped_column(String(64))


class SigningKey(Base):
    """A private key that signs the ID tokens and the UserInfo responses."""

    __tablename__ = "signing_key"

    kid: Mapped[str] = mapped_column(String(64), primary_key=True)
    alg: Mapped[str] = mapped_column(String(16))
    jwk: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[int] = mapped_column(Integer)
    active: Mapped[bool] = mapped_column(Boolean)

    @property
    def created(self) -> datetime.datetime:
        return datetime.datetime.fromtimestamp(self.created_at, datetime.UTC)


class Persona(Base):
    __tablename__ = "persona"
    # SQLite reuses the id of a deleted row without it. A browser session
    # that still holds that id would then act as another persona.
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sub: Mapped[str] = mapped_column(String(255), unique=True)
    claims: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    picture_svg: Mapped[str | None] = mapped_column(Text)

    codes: Mapped[list["AuthorizationCode"]] = relationship(
        back_populates="persona", cascade="all, delete-orphan"
    )
    tokens: Mapped[list["Token"]] = relationship(
        back_populates="persona", cascade="all, delete-orphan"
    )
    consents: Mapped[list["Consent"]] = relationship(
        back_populates="persona", cascade="all, delete-orphan"
    )

    def __str__(self) -> str:
        return self.claims.get("name") or self.preferred_username or self.sub

    @property
    def preferred_username(self) -> str | None:
        return self.claims.get("preferred_username")

    @property
    def picture_url(self) -> str | None:
        """Return the picture claim: the stored URL, else the generated avatar, if any."""
        if self.claims.get("picture"):
            return self.claims["picture"]

        if self.picture_svg:
            return url_for("oauth.persona_picture", persona_id=self.id, _external=True)

        return None


#: Characters that need no escaping in a URL path (RFC 3986 §2.3).
CLIENT_ID_PATTERN = re.compile(r"[A-Za-z0-9._~-]{1,48}")
RESERVED_CLIENT_IDS = ("new", ".", "..")


def is_valid_client_id(value: object) -> bool:
    """Return whether the client_id can be a segment of the admin URLs."""
    return (
        isinstance(value, str)
        and CLIENT_ID_PATTERN.fullmatch(value) is not None
        and value not in RESERVED_CLIENT_IDS
    )


class Client(Base, OAuth2ClientMixin):
    __tablename__ = "client"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    #: Set for the clients that registered themselves (RFC 7591).
    registration_access_token: Mapped[str | None] = mapped_column(
        String(255), unique=True
    )

    @property
    def is_dynamic(self) -> bool:
        return self.registration_access_token is not None

    def check_endpoint_auth_method(self, method: str, endpoint: str) -> bool:
        # Authlib checks the method for the token endpoint only. Per RFC 7009
        # §2.1, the revocation endpoint authenticates confidential clients too.
        return self.token_endpoint_auth_method == method

    def update_secret(self) -> None:
        """Give a secret to a client whose method needs one, and drop it otherwise."""
        if self.token_endpoint_auth_method not in SECRET_AUTH_METHODS:
            self.client_secret = ""
        elif not self.client_secret:
            self.client_secret = secrets.token_urlsafe(36)


class ClientAssertion(Base):
    """The jti of a client assertion, so that it is used only once (RFC 7523 §3)."""

    __tablename__ = "client_assertion"
    __table_args__ = (UniqueConstraint("client_id", "jti"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client_id: Mapped[str] = mapped_column(String(48))
    jti: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[int] = mapped_column(Integer)


class AuthorizationCode(Base, OAuth2AuthorizationCodeMixin):
    __tablename__ = "authorization_code"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    persona_id: Mapped[int] = mapped_column(Integer, ForeignKey("persona.id"))
    persona: Mapped[Persona] = relationship(back_populates="codes")
    claims_request: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    # The browser session of the code. Per Back-Channel §2.1, the ID tokens hold it.
    sid: Mapped[str | None] = mapped_column(String(64))
    # The grant of the tokens that come from the code, at both endpoints in
    # the hybrid flow.
    grant_id: Mapped[str] = mapped_column(String(48))

    def get_claims_request(self) -> dict[str, Any] | None:
        return self.claims_request

    def get_sid(self) -> str | None:
        return self.sid


class Token(Base, OAuth2TokenMixin):
    __tablename__ = "token"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Tokens of the client credentials grant have no persona.
    persona_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("persona.id"))
    persona: Mapped[Persona | None] = relationship(back_populates="tokens")
    refresh_token_expires_at: Mapped[int | None] = mapped_column(Integer)
    # The authorization code that the token comes from, if any.
    authorization_code: Mapped[str | None] = mapped_column(String(120), index=True)
    # The tokens of one authorization share it: a refreshed token keeps it.
    grant_id: Mapped[str | None] = mapped_column(String(48), index=True)
    # The claims parameter of the authorization request, if any.
    claims_request: Mapped[dict[str, Any] | None] = mapped_column(JSON)

    def get_client(self) -> "Client":
        # Deleting a client deletes its tokens.
        return db.session.scalars(
            select(Client).filter_by(client_id=self.client_id)
        ).one()

    def is_refresh_token_active(self) -> bool:
        if self.refresh_token_revoked_at or self.refresh_token_expires_at is None:
            return False

        return self.refresh_token_expires_at >= time.time()


class Consent(Base):
    """The scopes that a persona granted to a client."""

    __tablename__ = "consent"
    __table_args__ = (UniqueConstraint("persona_id", "client_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    persona_id: Mapped[int] = mapped_column(Integer, ForeignKey("persona.id"))
    client_id: Mapped[str] = mapped_column(String(48))
    scope: Mapped[str] = mapped_column(Text, default="")
    granted_at: Mapped[int] = mapped_column(Integer)
    persona: Mapped[Persona] = relationship(back_populates="consents")

    def covers(self, scope: str | None) -> bool:
        return set(scope_to_list(scope) or []) <= set(self.scope.split())
