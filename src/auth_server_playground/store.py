import copy
import json
import secrets
import time
from collections.abc import Collection
from collections.abc import Sequence
from os import PathLike
from typing import Any

from flask import Flask
from sqlalchemy import delete
from sqlalchemy import select
from sqlalchemy.exc import DatabaseError
from sqlalchemy.exc import IntegrityError

from .keys import ensure_keys
from .models import SETTINGS_ID
from .models import AuthorizationCode
from .models import Client
from .models import ClientAssertion
from .models import Consent
from .models import Persona
from .models import Settings
from .models import Token
from .models import db
from .personas import default_personas
from .settings import Document
from .settings import default_document
from .settings import signing_algorithms
from .settings import validate_document
from .snapshot import check_snapshot
from .snapshot import snapshot_rows


def init_database(
    app: Flask, initial_snapshot: str | PathLike[str] | None = None
) -> str:
    """Create the tables, the settings and the default personas.

    With an initial snapshot file, an empty database gets its content
    instead of the defaults. The file is checked even if the database is
    not empty.

    Several workers may run it at the same time on an empty database. The
    settings row has a fixed id, so only one worker can insert it, with the
    personas, clients and signing keys in the same transaction.

    Return the stored secret key.
    """
    snapshot = read_snapshot(initial_snapshot) if initial_snapshot else None
    with app.app_context():
        create_tables()
        if (row := stored_settings()) is not None:
            return row.secret_key

        document = snapshot["configuration"] if snapshot else default_document()
        db.session.add(
            Settings(
                id=SETTINGS_ID,
                document=document,
                revision=1,
                secret_key=secrets.token_hex(32),
            )
        )
        db.session.add_all(snapshot_rows(snapshot) if snapshot else default_personas())
        try:
            ensure_keys(signing_algorithms(document))
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            # Without the settings, the error has another cause.
            if stored_settings() is None:
                raise

        return settings_row().secret_key


def read_snapshot(path: str | PathLike[str]) -> dict[str, Any]:
    with open(path, encoding="utf-8") as file:
        snapshot = json.load(file)

    check_snapshot(snapshot)
    return snapshot


def create_tables() -> None:
    """Create the missing tables, even when other workers create them too."""
    # Another worker may create each table first, so there is one retry per table.
    for _ in db.metadata.sorted_tables:
        try:
            db.create_all()
            return
        except DatabaseError:
            db.session.rollback()

    db.create_all()


def stored_settings() -> Settings | None:
    return db.session.get(Settings, SETTINGS_ID)


def settings_row() -> Settings:
    """Return the settings row, that init_database creates."""
    return db.session.get_one(Settings, SETTINGS_ID)


def current_document() -> Document:
    """Return a copy of the document, that the caller may change."""
    return copy.deepcopy(settings_row().document)


def save_document(document: Document) -> None:
    """Validate and store the document. The server is rebuilt on the next request."""
    validate_document(document)
    row = settings_row()
    row.document = copy.deepcopy(document)
    # Computed by the database, so that two saves at the same time do not
    # write the same revision.
    row.revision = Settings.revision + 1
    ensure_keys(signing_algorithms(document))
    db.session.commit()


def reset_document() -> Document:
    """Restore the default document, and return it."""
    document = default_document()
    # A new salt would change the sub of every pairwise client.
    document["settings"]["pairwise_salt"] = current_document()["settings"][
        "pairwise_salt"
    ]
    save_document(document)
    return document


def renew_initial_access_token() -> str:
    """Replace the initial access token, and return the new one."""
    document = current_document()
    token = secrets.token_urlsafe(32)
    document["settings"]["initial_access_token"] = token
    save_document(document)
    return token


def regenerate_secret(client: Client) -> None:
    """Replace the secret of a client that has one."""
    client.client_secret = secrets.token_urlsafe(36)
    db.session.commit()


def delete_persona(persona: Persona) -> None:
    """Delete the persona. The model also deletes its codes, tokens and consents."""
    db.session.delete(persona)
    db.session.commit()


def revoke_consent(consent: Consent) -> None:
    db.session.delete(consent)
    db.session.commit()


def save_client(
    metadata: dict[str, Any],
    client: Client | None = None,
    client_id: str | None = None,
) -> Client:
    """Create or update the client, and return it."""
    if client is None:
        client = Client(
            client_id=client_id or secrets.token_urlsafe(18),
            client_id_issued_at=int(time.time()),
        )
        db.session.add(client)

    client.set_client_metadata(metadata)
    client.update_secret()
    db.session.commit()
    return client


def delete_client_rows(client_id: str) -> None:
    """Delete the codes, tokens, consents and assertions of the client."""
    for model in (AuthorizationCode, Token, Consent, ClientAssertion):
        db.session.execute(delete(model).filter_by(client_id=client_id))


def delete_client(client: Client) -> None:
    """Delete the client with its codes, tokens, consents and assertions."""
    delete_client_rows(client.client_id)
    db.session.delete(client)
    db.session.commit()


def dynamic_clients() -> Sequence[Client]:
    """Return the clients that registered themselves."""
    query = select(Client).where(Client.registration_access_token.is_not(None))
    return db.session.scalars(query.order_by(Client.id)).all()


def delete_dynamic_clients(client_ids: Collection[str]) -> int:
    """Delete these dynamic clients as delete_client does. Return their number.

    The other clients in client_ids stay.
    """
    clients = [client for client in dynamic_clients() if client.client_id in client_ids]
    for client in clients:
        delete_client_rows(client.client_id)
        db.session.delete(client)

    db.session.commit()
    return len(clients)
