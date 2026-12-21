"""Export and import the whole state of the playground."""

from typing import Any

from authlib.oauth2.rfc7591 import ClientMetadataClaims
from authlib.oauth2.rfc9101 import ClientMetadataClaims as RequestObjectClaims
from authlib.oidc.backchannel import ClientMetadataClaims as BackchannelClaims
from authlib.oidc.registration import ClientMetadataClaims as OIDCClientMetadataClaims
from authlib.oidc.rpinitiated import ClientMetadataClaims as EndSessionClaims
from joserfc.errors import JoseError
from sqlalchemy import delete
from sqlalchemy import select

from .client_keys import client_key_errors
from .client_metadata import client_metadata_errors
from .client_metadata import grant_type_errors
from .client_metadata import is_valid_max_age
from .keys import KEY_TYPES
from .keys import all_keys
from .keys import ensure_keys
from .keys import is_valid_key
from .models import SETTINGS_ID
from .models import AuthorizationCode
from .models import Base
from .models import Client
from .models import ClientAssertion
from .models import Consent
from .models import Persona
from .models import Settings
from .models import SigningKey
from .models import Token
from .models import db
from .models import is_valid_client_id
from .personas import invalid_claims
from .personas import is_valid_sub
from .settings import CLIENT_JWT_ALGORITHMS
from .settings import ID_TOKEN_ALGORITHMS
from .settings import MAX_LIFETIME
from .settings import REQUEST_OBJECT_ALGORITHMS
from .settings import SUBJECT_TYPES
from .settings import USERINFO_ALGORITHMS
from .settings import InvalidDocument
from .settings import signing_algorithms
from .settings import validate_document

SNAPSHOT_VERSION = 1

#: The last second of the year 9999, the end of what a datetime holds.
MAX_TIMESTAMP = 253402300799

CLIENT_TIMESTAMPS = ("client_id_issued_at", "client_secret_expires_at")


class SnapshotError(ValueError):
    """The snapshot cannot be imported."""


def client_item(client: Client) -> dict[str, Any]:
    """Return the client in the snapshot format, with its secret."""
    return {
        "client_id": client.client_id,
        "client_secret": client.client_secret,
        "client_id_issued_at": client.client_id_issued_at,
        "client_secret_expires_at": client.client_secret_expires_at,
        "registration_access_token": client.registration_access_token,
        "client_metadata": client.client_metadata,
    }


def export_snapshot() -> dict[str, Any]:
    """Return the configuration, the personas, the clients and the keys.

    The client secrets and the private keys are included. The secret key is not.
    """
    return {
        "version": SNAPSHOT_VERSION,
        "configuration": db.session.get_one(Settings, SETTINGS_ID).document,
        "personas": [
            {"sub": p.sub, "claims": p.claims, "picture_svg": p.picture_svg}
            for p in db.session.scalars(select(Persona).order_by(Persona.id))
        ],
        "clients": [
            client_item(c)
            for c in db.session.scalars(select(Client).order_by(Client.id))
        ],
        "keys": [
            {
                "kid": key.kid,
                "alg": key.alg,
                "jwk": key.jwk,
                "created_at": key.created_at,
                "active": key.active,
            }
            for key in all_keys()
        ],
    }


def all_unique(values: list[Any]) -> bool:
    return len(set(values)) == len(values)


def check_snapshot(data: Any) -> None:
    """Raise SnapshotError if the snapshot cannot be imported."""
    if not isinstance(data, dict):
        raise SnapshotError("A snapshot is a JSON object.")

    if data.get("version") != SNAPSHOT_VERSION:
        raise SnapshotError(f"Unknown snapshot version: {data.get('version')!r}.")

    for key in ("configuration", "personas", "clients", "keys"):
        if key not in data:
            raise SnapshotError(f"The snapshot has no {key!r}.")

    try:
        validate_document(data["configuration"])
    except InvalidDocument as error:
        raise SnapshotError(str(error)) from error

    check_personas(data["personas"])
    check_clients(data["clients"])
    check_keys(data["keys"])


def check_personas(personas: Any) -> None:
    if not isinstance(personas, list) or not all(
        isinstance(persona, dict) for persona in personas
    ):
        raise SnapshotError("The personas are a list of JSON objects.")

    subs = [persona.get("sub") for persona in personas]
    if not all(is_valid_sub(sub) for sub in subs) or not all_unique(subs):
        raise SnapshotError(
            "Each persona needs its own sub, of at most 255 printable ASCII characters."
        )

    if not all(isinstance(persona.get("claims"), dict) for persona in personas):
        raise SnapshotError("The claims of a persona are a JSON object.")

    for persona in personas:
        if invalid := invalid_claims(persona["claims"]):
            raise SnapshotError(
                f"Persona {persona['sub']!r}: wrong type for {', '.join(invalid)}."
            )

    if not all(
        isinstance(persona.get("picture_svg"), str | None) for persona in personas
    ):
        raise SnapshotError("The picture_svg of a persona is a string.")

    usernames = [
        persona["claims"]["preferred_username"]
        for persona in personas
        if persona["claims"].get("preferred_username")
    ]
    if not all_unique(usernames):
        raise SnapshotError("Each persona needs its own preferred_username.")


def check_clients(clients: Any) -> None:
    if not isinstance(clients, list) or not all(
        isinstance(client, dict) for client in clients
    ):
        raise SnapshotError("The clients are a list of JSON objects.")

    client_ids = [client.get("client_id") for client in clients]
    if not all(is_valid_client_id(i) for i in client_ids) or not all_unique(client_ids):
        raise SnapshotError(
            "Each client needs its own client_id, "
            "of 1 to 48 letters, digits, and . _ ~ - characters."
        )

    if not all(
        isinstance(client.get("client_secret"), str | None) for client in clients
    ):
        raise SnapshotError("The client_secret of a client is a string.")

    tokens = [client.get("registration_access_token") for client in clients]
    if not all(
        token is None or (isinstance(token, str) and 0 < len(token) <= 255)
        for token in tokens
    ):
        raise SnapshotError(
            "The registration_access_token of a client is a string "
            "of 1 to 255 characters, or null."
        )

    if not all_unique([token for token in tokens if token is not None]):
        raise SnapshotError("Each client needs its own registration_access_token.")

    if not all(
        client.get(key) is None or is_timestamp(client[key])
        for client in clients
        for key in CLIENT_TIMESTAMPS
    ):
        raise SnapshotError(
            f"The timestamps of a client are numbers of seconds, from 0 to {MAX_TIMESTAMP}."
        )

    for client in clients:
        check_client_metadata(client)


def is_timestamp(value: object) -> bool:
    """Tell whether the value is a number of seconds that a datetime holds."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= MAX_TIMESTAMP
    )


#: The client metadata of features that the server does not support. With
#: server options, Authlib's get_claims_options would not refuse them either:
#: it only checks a value when the server publishes the matching list.
UNSUPPORTED_CLIENT_METADATA = (
    "userinfo_encrypted_response_alg",
    "userinfo_encrypted_response_enc",
    "id_token_encrypted_response_alg",
    "id_token_encrypted_response_enc",
)


def check_openid_values(client_id: str, metadata: dict[str, Any]) -> None:
    """Refuse the OpenID Connect values that the form or the signing cannot handle."""
    max_age = metadata.get("default_max_age")
    if max_age is not None and not is_valid_max_age(max_age):
        raise SnapshotError(
            f"Client {client_id!r}: default_max_age is a number of seconds, "
            f"from 0 to {MAX_LIFETIME}."
        )

    alg = metadata.get("id_token_signed_response_alg")
    if alg is not None and alg not in ID_TOKEN_ALGORITHMS:
        raise SnapshotError(
            f"Client {client_id!r}: id_token_signed_response_alg is one of "
            f"{', '.join(ID_TOKEN_ALGORITHMS)}."
        )

    alg = metadata.get("userinfo_signed_response_alg")
    if alg is not None and alg not in USERINFO_ALGORITHMS:
        raise SnapshotError(
            f"Client {client_id!r}: userinfo_signed_response_alg is one of "
            f"{', '.join(USERINFO_ALGORITHMS)}."
        )

    subject_type = metadata.get("subject_type")
    if subject_type is not None and subject_type not in SUBJECT_TYPES:
        raise SnapshotError(
            f"Client {client_id!r}: subject_type is one of {', '.join(SUBJECT_TYPES)}."
        )


def check_key_values(client_id: str, metadata: dict[str, Any]) -> None:
    """Refuse the key values that the server cannot use."""
    for key, algorithms in (
        ("token_endpoint_auth_signing_alg", CLIENT_JWT_ALGORITHMS),
        ("request_object_signing_alg", REQUEST_OBJECT_ALGORITHMS),
    ):
        alg = metadata.get(key)
        if alg is not None and alg not in algorithms:
            raise SnapshotError(
                f"Client {client_id!r}: {key} is one of {', '.join(algorithms)}."
            )

    if errors := client_key_errors(metadata):
        raise SnapshotError(f"Client {client_id!r}: {' '.join(errors.values())}")


def check_client_metadata(client: dict[str, Any]) -> None:
    metadata = client.get("client_metadata")
    if not isinstance(metadata, dict):
        raise SnapshotError("The metadata of a client is a JSON object.")

    if unsupported := [
        key for key in UNSUPPORTED_CLIENT_METADATA if metadata.get(key) is not None
    ]:
        raise SnapshotError(
            f"Client {client['client_id']!r}: the server does not support "
            f"{', '.join(unsupported)}."
        )

    check_openid_values(client["client_id"], metadata)
    # Without server options: a client may disagree with the server.
    try:
        ClientMetadataClaims(metadata, {}).validate()
        OIDCClientMetadataClaims(metadata, {}).validate()
        RequestObjectClaims(metadata, {}).validate()
        EndSessionClaims(metadata, {}).validate()
        BackchannelClaims(metadata, {}).validate()
    except JoseError as error:
        raise SnapshotError(f"Client {client['client_id']!r}: {error}") from error

    # After the claims: Authlib refuses the values of the wrong type.
    check_key_values(client["client_id"], metadata)
    if errors := grant_type_errors(metadata):
        raise SnapshotError(
            f"Client {client['client_id']!r}: {' '.join(errors.values())}"
        )

    # Without server options too: a client without subject_type is checked as
    # public, so the export of a server always imports again.
    if errors := client_metadata_errors(metadata, {}):
        raise SnapshotError(
            f"Client {client['client_id']!r}: {' '.join(errors.values())}"
        )


def check_keys(items: Any) -> None:
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise SnapshotError("The keys are a list of JSON objects.")

    for item in items:
        if not isinstance(item.get("alg"), str) or item["alg"] not in KEY_TYPES:
            raise SnapshotError(f"Unknown key algorithm: {item.get('alg')!r}.")

        if not is_valid_key(item.get("jwk"), item["alg"], item.get("kid")):
            raise SnapshotError(
                f"Key {item.get('kid')!r} is not a private {item['alg']} key "
                "whose kid is its thumbprint."
            )

        if not is_timestamp(item.get("created_at")):
            raise SnapshotError(
                f"The created_at of a key is a number of seconds, from 0 to {MAX_TIMESTAMP}."
            )

        if not isinstance(item.get("active"), bool):
            raise SnapshotError("The active value of a key is true or false.")

    if not all_unique([item["kid"] for item in items]):
        raise SnapshotError("Each key needs its own kid.")

    if not all_unique([item["alg"] for item in items if item["active"]]):
        raise SnapshotError("Each algorithm has at most one active key.")


def snapshot_rows(data: dict[str, Any]) -> list[Base]:
    """Return the personas, the clients and the keys of a checked snapshot."""
    rows: list[Base] = [
        Persona(
            sub=persona["sub"],
            claims=persona["claims"],
            picture_svg=persona.get("picture_svg"),
        )
        for persona in data["personas"]
    ]
    for item in data["clients"]:
        client = Client(
            client_id=item["client_id"],
            client_secret=item.get("client_secret") or "",
            client_id_issued_at=item.get("client_id_issued_at") or 0,
            client_secret_expires_at=item.get("client_secret_expires_at") or 0,
            registration_access_token=item.get("registration_access_token"),
        )
        client.set_client_metadata(item["client_metadata"])
        rows.append(client)

    rows.extend(
        SigningKey(
            kid=item["kid"],
            alg=item["alg"],
            jwk=item["jwk"],
            created_at=item["created_at"],
            active=item["active"],
        )
        for item in data["keys"]
    )
    return rows


def import_snapshot(data: dict[str, Any]) -> None:
    """Replace the configuration, the personas, the clients and the keys.

    Codes, tokens and consents are deleted. The secret key is kept. Each enabled
    algorithm without an active key gets a new key. Nothing changes if the
    snapshot is not valid.
    """
    check_snapshot(data)
    try:
        for model in (
            Token,
            AuthorizationCode,
            Consent,
            ClientAssertion,
            Client,
            Persona,
            SigningKey,
        ):
            db.session.execute(delete(model))

        db.session.add_all(snapshot_rows(data))
        row = db.session.get_one(Settings, SETTINGS_ID)
        row.document = data["configuration"]
        row.revision = Settings.revision + 1
        ensure_keys(signing_algorithms(data["configuration"]))
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
