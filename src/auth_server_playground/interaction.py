import secrets
import time
from collections.abc import Iterable
from collections.abc import Sequence
from typing import Any
from urllib.parse import parse_qs
from urllib.parse import urlsplit

from authlib.oauth2 import AuthorizationSession
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749.util import scope_to_list
from authlib.oidc.core import AuthorizationSessionMixin
from authlib.oidc.core import get_requested_acr_values
from flask import Blueprint
from flask import flash
from flask import redirect
from flask import render_template
from flask import request
from flask import session
from flask import url_for
from flask_babel import gettext as _
from sqlalchemy import select
from werkzeug.wrappers import Response
from wtforms.fields import SelectChoice

from . import backchannel
from . import personas
from .backchannel import LogoutResult
from .forms import ActionForm
from .forms import SelectPersonaForm
from .i18n import preferred_language
from .models import Client
from .models import Consent
from .models import Persona
from .models import db
from .settings import claims_supported
from .settings import is_backchannel_logout_enabled
from .store import current_document

bp = Blueprint("interaction", __name__)

SESSION_PERSONA = "persona_id"
SESSION_AUTH_TIME = "auth_time"
SESSION_SID = "sid"
SESSION_LOGOUT_CLIENTS = "logout_clients"
SESSION_REQUEST_URI = "request_uri"


class PlaygroundSession(AuthorizationSession, AuthorizationSessionMixin):
    """The facts that Authlib needs to apply prompt, max_age and the consents.

    AuthorizationSession keeps the start time of the requests in the Flask
    session.
    """

    def get_interaction_time(
        self, request: OAuth2Request[Client, Persona], interaction: str
    ) -> float | None:
        if interaction == "login":
            return self.session.get(SESSION_AUTH_TIME)

        if interaction != "consent":
            return None

        consent = self.covering_consent(request)
        return consent.granted_at if consent else None

    def get_acr(self, request: OAuth2Request[Client, Persona]) -> str | None:
        """Return the first requested acr value. The playground meets any value."""
        values = get_requested_acr_values(request)
        return values[0] if values else None

    def is_account_selection_needed(
        self, request: OAuth2Request[Client, Persona]
    ) -> bool:
        """Tell if the login_hint is about another persona."""
        hint = request.payload.data.get("login_hint")
        if not hint:
            return False

        hinted = hinted_persona(db.session.scalars(select(Persona)).all(), hint)
        return hinted is not None and hinted.id != self.user.id

    def is_consent_needed(self, request: OAuth2Request[Client, Persona]) -> bool:
        return self.covering_consent(request) is None

    def get_sid(self) -> str | None:
        return self.session.get(SESSION_SID)

    def covering_consent(
        self, request: OAuth2Request[Client, Persona]
    ) -> Consent | None:
        """Return the stored consent when it covers the scope, else None."""
        consent = stored_consent(self.user.id, request.client.client_id)
        if consent is None or not consent.covers(request.scope):
            return None

        return consent


def stored_consent(persona_id: int, client_id: str) -> Consent | None:
    """Return the consent of the persona for the client, or None."""
    return db.session.scalar(
        select(Consent).filter_by(persona_id=persona_id, client_id=client_id)
    )


def grant_consent(persona: Persona, client_id: str, scope: str | None) -> Consent:
    """Store the consent, merged with the scopes granted before."""
    consent = stored_consent(persona.id, client_id)
    if consent is None:
        consent = Consent(persona_id=persona.id, client_id=client_id, scope="")
        db.session.add(consent)

    scopes = consent.scope.split()
    scopes.extend(item for item in scope_to_list(scope) or [] if item not in scopes)
    consent.scope = " ".join(scopes)
    consent.granted_at = int(time.time())
    db.session.commit()
    return consent


def extra_claims(claims_request: dict[str, Any] | None, scope: str | None) -> list[str]:
    """Return the claims that the claims parameter asks for beyond the scope."""
    if not claims_request:
        return []

    given = claims_supported(scope_to_list(scope) or [])
    requested = [
        claim
        for member in ("userinfo", "id_token")
        for claim in claims_request.get(member) or {}
    ]
    return [claim for claim in dict.fromkeys(requested) if claim not in given]


def current_persona() -> Persona | None:
    """Return the persona of the session, or None."""
    persona_id = session.get(SESSION_PERSONA)
    if persona_id is None:
        return None

    persona = db.session.get(Persona, persona_id)
    if persona is None or SESSION_SID not in session:
        # A session from before back-channel logout has no sid. Its ID tokens
        # would have no sid, and its clients would never be notified.
        forget_persona()
        return None

    return persona


def forget_persona() -> None:
    session.pop(SESSION_PERSONA, None)
    session.pop(SESSION_AUTH_TIME, None)
    session.pop(SESSION_SID, None)
    session.pop(SESSION_LOGOUT_CLIENTS, None)


def end_browser_session() -> list[LogoutResult]:
    """End the session of the browser, and notify its clients.

    Return the logout results. A deleted persona notifies nobody.
    """
    persona = current_persona()
    sid = session.get(SESSION_SID)
    client_ids = session.get(SESSION_LOGOUT_CLIENTS, [])
    forget_persona()
    if persona is None or sid is None:
        return []

    if not is_backchannel_logout_enabled(current_document()):
        return []

    return backchannel.notify(persona, sid, client_ids)


def flash_logout_results(results: Iterable[LogoutResult]) -> None:
    for result in results:
        if result.ok:
            flash(
                _(
                    "Back-channel logout sent to %(client)s: HTTP %(status)s.",
                    client=result.client_name,
                    status=result.status,
                ),
                "success",
            )
            continue

        flash(
            _(
                "Back-channel logout to %(client)s failed: %(reason)s.",
                client=result.client_name,
                reason=result.error or f"HTTP {result.status}",
            ),
            "error",
        )


def remember_logout_client(client: Client) -> None:
    """Add the client to the clients to notify when the session ends.

    Only a client with a backchannel_logout_uri goes in the list. So the list
    stays small in the session cookie.
    """
    if not client.client_metadata.get("backchannel_logout_uri"):
        return

    clients = session.get(SESSION_LOGOUT_CLIENTS, [])
    if client.client_id not in clients:
        session[SESSION_LOGOUT_CLIENTS] = [*clients, client.client_id]


def is_local_path(url: str) -> bool:
    """Tell whether the URL is a path on this server, and not another site."""
    if not url.isprintable() or "\\" in url:
        return False

    return url.startswith("/") and not url.startswith("//")


def after_interaction() -> Response:
    next_url = request.args.get("next")
    if next_url and is_local_path(next_url):
        return redirect(next_url)

    return redirect(url_for("root"))


def authorization_params(next_url: str | None) -> dict[str, str]:
    """Return the parameters of the authorization request in next_url, or {}."""
    if not next_url:
        return {}

    url = urlsplit(next_url)
    if url.path != url_for("oauth.authorize"):
        return {}

    return {key: values[0] for key, values in parse_qs(url.query).items()}


def requesting_client(next_url: str | None) -> Client | None:
    """Return the client of the authorization request in next_url, or None."""
    client_id = authorization_params(next_url).get("client_id")
    if not client_id:
        return None

    return db.session.scalar(select(Client).filter_by(client_id=client_id))


def hinted_persona(personas: Sequence[Persona], hint: str | None) -> Persona | None:
    """Return the persona whose sub or email is the login_hint, or None."""
    if not hint:
        return None

    folded = hint.casefold()
    return next(
        (
            p
            for p in personas
            if hint == p.sub or folded == p.claims.get("email", "").casefold()
        ),
        None,
    )


@bp.route("/interaction/persona", methods=["GET", "POST"])
def select_persona() -> str | Response:
    form = SelectPersonaForm()
    all_personas = db.session.scalars(select(Persona).order_by(Persona.id)).all()
    form.persona.choices = [
        SelectChoice(persona.id, str(persona)) for persona in all_personas
    ]
    next_url = request.args.get("next")
    if not form.is_submitted():
        hint = request.args.get("login_hint")
        selected = hinted_persona(all_personas, hint) or current_persona()
        if selected is not None:
            form.persona.data = selected.id

    if not form.validate_on_submit():
        return render_template(
            "interaction/select_persona.html",
            form=form,
            random_form=ActionForm(prefix="random"),
            personas={persona.id: persona for persona in all_personas},
            client=requesting_client(next_url),
        )

    act_as(form.persona.data)
    return after_interaction()


def act_as(persona_id: int) -> None:
    """Start a session for the persona, or authenticate it again."""
    if session.get(SESSION_PERSONA) != persona_id or SESSION_SID not in session:
        flash_logout_results(end_browser_session())
        session[SESSION_PERSONA] = persona_id
        session[SESSION_SID] = secrets.token_urlsafe(16)
        session[SESSION_LOGOUT_CLIENTS] = []

    session[SESSION_AUTH_TIME] = int(time.time())


@bp.route("/interaction/persona/random", methods=["POST"])
def random_persona() -> Response:
    locale = personas.random_locale_for(preferred_language())
    act_as(personas.create_random_persona(locale).id)
    return after_interaction()


@bp.route("/interaction/forget", methods=["POST"])
def forget() -> Response:
    flash_logout_results(end_browser_session())
    return redirect(url_for("admin.index"))
