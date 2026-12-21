"""Management API, for the test tools."""

from flask import Blueprint
from flask import jsonify
from flask import request
from flask.typing import ResponseReturnValue

from .csrf import csrf
from .keys import rotate_key
from .settings import signing_algorithms
from .store import current_document

bp = Blueprint("api", __name__, url_prefix="/admin/api")
csrf.exempt(bp)


@bp.before_request
def require_json() -> ResponseReturnValue | None:
    """Refuse the requests that a form on another site can send."""
    if not request.is_json:
        return jsonify(error="The request body must be JSON."), 415

    return None


@bp.post("/keys/rotate")
def rotate_keys() -> ResponseReturnValue:
    """Add a new active key for each enabled algorithm."""
    new_keys = [rotate_key(alg) for alg in signing_algorithms(current_document())]
    return jsonify(keys=[{"alg": key.alg, "kid": key.kid} for key in new_keys])
