"""The keys that sign the ID tokens and the UserInfo responses."""

import time
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Sequence
from typing import Any

from joserfc.errors import JoseError
from joserfc.errors import MissingKeyError
from joserfc.jwk import ECKey
from joserfc.jwk import Key
from joserfc.jwk import KeyParameters
from joserfc.jwk import KeySet
from joserfc.jwk import OKPKey
from joserfc.jwk import RSAKey
from joserfc.jwk import import_key
from joserfc.util import base64_to_int
from sqlalchemy import select
from sqlalchemy import update

from .models import SigningKey
from .models import db

GENERATORS: dict[str, Callable[[KeyParameters], RSAKey | ECKey | OKPKey]] = {
    "RS256": lambda parameters: RSAKey.generate_key(2048, parameters),
    "PS256": lambda parameters: RSAKey.generate_key(2048, parameters),
    "ES256": lambda parameters: ECKey.generate_key("P-256", parameters),
    "Ed25519": lambda parameters: OKPKey.generate_key("Ed25519", parameters),
}

#: The key type and curve of each algorithm.
KEY_TYPES = {
    "RS256": ("RSA", None),
    "PS256": ("RSA", None),
    "ES256": ("EC", "P-256"),
    "Ed25519": ("OKP", "Ed25519"),
}


#: Per RFC 7518 §3.3 and §3.5, RS256 and PS256 need a key of 2048 bits or more.
MIN_RSA_BITS = 2048


class KeyInUse(ValueError):
    """The key is the active key of an enabled algorithm."""


def generate_jwk(alg: str) -> dict[str, Any]:
    """Return a new private JWK for the algorithm. Its kid is its thumbprint."""
    key = GENERATORS[alg]({"alg": alg, "use": "sig"})
    key.ensure_kid()
    return key.as_dict(private=True)


def is_long_rsa_modulus(n: object) -> bool:
    return isinstance(n, str) and base64_to_int(n).bit_length() >= MIN_RSA_BITS


def is_valid_key(jwk: object, alg: str, kid: str) -> bool:
    """Tell if the JWK is a private signing key of the algorithm, with its thumbprint as kid."""
    if not isinstance(jwk, dict) or (jwk.get("kty"), jwk.get("crv")) != KEY_TYPES[alg]:
        return False

    try:
        # joserfc only warns about a short RSA key, and signs with it.
        if jwk["kty"] == "RSA" and not is_long_rsa_modulus(jwk.get("n")):
            return False

        # joserfc raises ValueError, KeyError or TypeError, not only JoseError,
        # for some malformed keys. The pre-check above covers kty and crv.
        key = import_key(jwk)
        assert isinstance(key, RSAKey | ECKey | OKPKey)

        key.check_use("sig")
        key.check_key_op("sign")
        # joserfc builds a private OKP key from "d" and ignores "x". So the
        # public part of the JWK must give the same thumbprint as "d".
        public = type(key).import_key(key.as_pem(private=False))
    except (JoseError, ValueError):
        return False

    return (
        key.is_private
        and key.alg == alg
        and key.kid == kid == key.thumbprint() == public.thumbprint()
    )


def active_key(alg: str) -> SigningKey | None:
    return db.session.scalar(select(SigningKey).filter_by(alg=alg, active=True))


def active_kid(alg: str) -> str | None:
    key = active_key(alg)
    return key.kid if key else None


def add_key(alg: str) -> SigningKey:
    """Add a new active key for the algorithm, and retire the previous one."""
    db.session.execute(
        update(SigningKey).filter_by(alg=alg, active=True).values(active=False)
    )
    jwk = generate_jwk(alg)
    key = SigningKey(
        kid=jwk["kid"], alg=alg, jwk=jwk, created_at=int(time.time()), active=True
    )
    db.session.add(key)
    return key


def ensure_keys(algorithms: Iterable[str]) -> None:
    """Add an active key for each algorithm that has none. The caller commits."""
    for alg in algorithms:
        if active_key(alg) is None:
            add_key(alg)


def rotate_key(alg: str) -> SigningKey:
    key = add_key(alg)
    db.session.commit()
    return key


def delete_key(key: SigningKey, enabled_algorithms: Iterable[str]) -> None:
    if key.active and key.alg in enabled_algorithms:
        raise KeyInUse(key.kid)

    db.session.delete(key)
    db.session.commit()


def all_keys() -> Sequence[SigningKey]:
    return db.session.scalars(
        select(SigningKey).order_by(SigningKey.created_at, SigningKey.kid)
    ).all()


def signing_key(alg: str) -> Key:
    """Return the active key of the algorithm, which signs the server JWTs."""
    key = active_key(alg)
    # The key is missing when the algorithm is no longer enabled, and its key
    # was deleted.
    if key is None:
        raise MissingKeyError(f"no active signing key for {alg}")

    return import_key(key.jwk)


def private_key_set() -> KeySet:
    """Return the active and retired keys.

    The retired keys still verify the id_token_hint of the ID tokens they
    signed.
    """
    return KeySet([import_key(key.jwk) for key in all_keys()])


def public_jwks() -> dict[str, list[dict[str, Any]]]:
    return {"keys": [import_key(key.jwk).as_dict(private=False) for key in all_keys()]}
