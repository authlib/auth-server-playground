from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode

from authlib.integrations.flask_oauth2 import current_token
from authlib.oauth2 import OAuth2Error
from authlib.oauth2.rfc6749.grants.base import AuthorizationEndpointMixin
from authlib.oauth2.rfc9101.errors import InvalidRequestUriError
from authlib.oidc.rpinitiated import EndSessionRequest
from flask import Blueprint
from flask import Response
from flask import abort
from flask import flash
from flask import g
from flask import jsonify
from flask import make_response
from flask import redirect
from flask import render_template
from flask import request
from flask import session
from flask import url_for
from flask.typing import ResponseReturnValue
from flask_babel import gettext as _

from .csrf import csrf
from .forms import ConsentForm
from .forms import EndSessionForm
from .interaction import SESSION_REQUEST_URI
from .interaction import SESSION_SID
from .interaction import PlaygroundSession
from .interaction import current_persona
from .interaction import extra_claims
from .interaction import grant_consent
from .keys import public_jwks
from .metadata import current_metadata
from .models import Client
from .models import Persona
from .models import db
from .server import PlaygroundAuthorizationServer
from .server import get_server
from .server import require_oauth
from .settings import is_end_session_enabled
from .settings import is_oidc_enabled
from .store import current_document
from .subjects import subject_for

bp = Blueprint("oauth", __name__)

#: The fields of the consent form. An authorization request has none of them.
CONSENT_FIELDS = {"csrf_token", "persona_id", "accept", "deny"}


def error_response(
    server: PlaygroundAuthorizationServer, error: OAuth2Error
) -> ResponseReturnValue:
    """Redirect the error to the client, or show it to the user.

    Per RFC 6749 §4.1.2.1, an error without a valid redirect URI is shown to the
    user, not redirected.
    """
    if error.redirect_uri:
        return server.handle_error_response(request, error)

    response = make_response(
        render_template("interaction/error.html", error=error), error.status_code
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/oauth/authorize", methods=["GET", "POST"])
@csrf.exempt
def authorize() -> ResponseReturnValue:
    # Per OIDC Core §3.1.2.1, the request may come as a POST. The selector
    # and the consent form need its parameters in the URL.
    if request.method == "POST" and not CONSENT_FIELDS & request.form.keys():
        query = urlencode(list(request.values.items(multi=True)))
        return redirect(f"{url_for('oauth.authorize')}?{query}", 303)

    # A client may send the authorization request itself by POST, without a
    # token (OIDC Core §3.1.2.1). Only the consent POST is checked.
    if request.method == "POST":
        csrf.protect()

    persona = current_persona()
    server = get_server()
    try:
        grant = server.get_consent_grant(session=PlaygroundSession(persona, session))
    except OAuth2Error as error:
        return error_response(server, error)

    # With a request object, Authlib reads the parameters from the object, not
    # from the URL. The consent page and its language follow Authlib.
    params = grant.request.payload.data
    g.authorization_params = params

    # Authlib stores the start time of the request before the selector, so
    # that a selection after it counts as a new login.
    if persona is None or {"login", "select_account"} & set(grant.interactions):
        return redirect(
            url_for(
                "interaction.select_persona",
                next=request.script_root + request.full_path,
                # A request object hides these parameters from the next URL.
                login_hint=params.get("login_hint"),
                ui_locales=params.get("ui_locales"),
            )
        )

    form = ConsentForm(persona_id=persona.id)
    if request.method != "POST":
        if "consent" not in grant.interactions:
            return server.create_authorization_response(grant=grant, grant_user=persona)

        return consent_page(form, grant, persona, params)

    # Only a field can be wrong now: CSRFProtect checked the token.
    if not form.validate():
        abort(400)

    if form.persona_id.data != persona.id:
        flash(_("The persona changed since this page was shown."), "warning")
        form.persona_id.data = persona.id
        return consent_page(form, grant, persona, params)

    if not form.accept.data:
        forget_request_object(grant)
        return server.create_authorization_response(grant=grant)

    if request_object_changed(grant):
        return server.create_authorization_response(
            grant=grant,
            error=InvalidRequestUriError(
                description="The request_uri gave another document after the consent page."
            ),
        )

    grant_consent(persona, grant.client.client_id, grant.request.scope)
    return server.create_authorization_response(grant=grant, grant_user=persona)


def remember_request_object(grant: AuthorizationEndpointMixin[Client, Persona]) -> None:
    """Keep the digest of the request object of the consent page (Authlib #971).

    The digests are kept by client and request_uri, so that two open consent
    pages do not clash.
    """
    digest = g.get("request_object_digest")
    if digest is None:
        return

    digests = session.get(SESSION_REQUEST_URI, {})
    digests.setdefault(grant.client.client_id, {})[request.args.get("request_uri")] = (
        digest
    )
    session[SESSION_REQUEST_URI] = digests
    # The session does not see the change of a nested dict.
    session.modified = True


def forget_request_object(
    grant: AuthorizationEndpointMixin[Client, Persona],
) -> str | None:
    """Remove the digest of this request, and return it."""
    digests = session.get(SESSION_REQUEST_URI, {})
    by_uri = digests.get(grant.client.client_id, {})
    digest = by_uri.pop(request.args.get("request_uri"), None)
    if not by_uri:
        digests.pop(grant.client.client_id, None)

    session.modified = True
    return digest


def request_object_changed(grant: AuthorizationEndpointMixin[Client, Persona]) -> bool:
    """Tell whether the request_uri gave another document than on the consent page."""
    stored = forget_request_object(grant)
    digest = g.get("request_object_digest")
    if digest is None:
        return False

    return stored != digest


def consent_page(
    form: ConsentForm,
    grant: AuthorizationEndpointMixin[Client, Persona],
    persona: Persona,
    params: Mapping[str, Any],
) -> str:
    remember_request_object(grant)
    return render_template(
        "interaction/consent.html",
        form=form,
        grant=grant,
        persona=persona,
        request_params={
            key: value for key, value in params.items() if key not in CONSENT_FIELDS
        },
        ui_locales=params.get("ui_locales"),
        extra_claims=extra_claims(
            getattr(grant.request, "claims_request", None), grant.request.scope
        ),
    )


@bp.route("/oauth/token", methods=["POST"])
@csrf.exempt
def issue_token() -> ResponseReturnValue:
    return get_server().create_token_response()


@bp.route("/oauth/revoke", methods=["POST"])
@csrf.exempt
def revoke_token() -> ResponseReturnValue:
    if not current_document()["settings"]["revocation_enabled"]:
        abort(404)

    return get_server().create_endpoint_response("revocation")


def registration_enabled() -> bool:
    return current_document()["settings"]["registration"] != "disabled"


@bp.route("/oauth/register", methods=["POST"])
@csrf.exempt
def register_client() -> ResponseReturnValue:
    if not registration_enabled():
        abort(404)

    return get_server().create_endpoint_response("client_registration")


@bp.route("/oauth/register/<client_id>", methods=["GET", "PUT", "DELETE"])
@csrf.exempt
def client_configuration(client_id: str) -> ResponseReturnValue:
    # ConfigurationEndpoint reads the client_id from the URL.
    if not registration_enabled():
        abort(404)

    return get_server().create_endpoint_response("client_configuration")


@bp.route("/oauth/userinfo", methods=["GET", "POST"])
@csrf.exempt
def userinfo() -> ResponseReturnValue:
    if not is_oidc_enabled(current_document()):
        abort(404)

    return get_server().create_endpoint_response("userinfo")


@bp.route("/.well-known/oauth-authorization-server")
def server_metadata() -> ResponseReturnValue:
    return jsonify(current_metadata())


@bp.route("/.well-known/openid-configuration")
def openid_configuration() -> ResponseReturnValue:
    document = current_document()
    if not is_oidc_enabled(document):
        abort(404)

    return jsonify(current_metadata(document))


@bp.route("/api/resource")
@require_oauth()
def resource() -> ResponseReturnValue:
    """Return what the access token gives access to."""
    token = current_token
    data = {"scope": token.scope, "client_id": token.client_id}
    if token.persona is not None:
        data["sub"] = subject_for(token.persona, token.get_client())

    return jsonify(data)


@bp.route("/personas/<int:persona_id>/picture.svg")
def persona_picture(persona_id: int) -> ResponseReturnValue:
    # The id, not the sub: a sub may hold "/" and could not be a path segment.
    persona = db.get_or_404(Persona, persona_id)
    if not persona.picture_svg:
        abort(404)

    response = Response(persona.picture_svg, mimetype="image/svg+xml")
    # The SVG comes from this origin: it must not run scripts.
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'"
    )
    return response


@bp.route("/oauth/jwks")
def jwks() -> ResponseReturnValue:
    response = jsonify(public_jwks())
    # A rotation must show at once.
    response.headers["Cache-Control"] = "no-cache"
    return response


def needs_logout_confirmation(
    end_session_request: EndSessionRequest[Client, Persona], persona: Persona
) -> bool:
    """Tell whether the user must confirm the logout of the persona.

    Per RP-Initiated §2 and §6, a valid hint for another persona or another
    session makes the request suspect.
    """
    claims = end_session_request.id_token_claims
    if end_session_request.needs_confirmation or claims is None:
        return True

    sid = claims.get("sid")
    if sid is not None and sid != session.get(SESSION_SID):
        return True

    return claims.get("sub") != subject_for(persona, end_session_request.client)


@bp.route("/oauth/end-session", methods=["GET", "POST"])
@csrf.exempt
def end_session() -> ResponseReturnValue:
    if not is_end_session_enabled(current_document()):
        abort(404)

    # Per RP-Initiated §2, the RP may send its request by POST. The
    # confirmation page needs its parameters in the URL.
    if request.method == "POST" and "confirm" not in request.form:
        query = urlencode(list(request.values.items(multi=True)))
        return redirect(f"{url_for('oauth.end_session')}?{query}", 303)

    # Only the confirmation form posts here now. Its check comes before the
    # validation: the confirmation of a persona logout lets the server
    # redirect without a hint.
    persona = current_persona()
    confirmed = request.method == "POST"
    if confirmed:
        csrf.protect()
        g.logout_confirmed = persona is not None

    server = get_server()
    try:
        end_session_request = server.validate_endpoint_request("end_session")
    except OAuth2Error as error:
        return error_response(server, error)

    assert isinstance(end_session_request, EndSessionRequest)

    if (
        not confirmed
        and persona is not None
        and needs_logout_confirmation(end_session_request, persona)
    ):
        return render_template(
            "interaction/end_session.html",
            form=EndSessionForm(),
            client=end_session_request.client,
            persona=persona,
        )

    response = server.create_endpoint_response("end_session", end_session_request)
    return response or render_template(
        "interaction/logged_out.html", results=g.get("logout_results", [])
    )
