import json
from typing import Any

from flask import Blueprint
from flask import abort
from flask import flash
from flask import jsonify
from flask import redirect
from flask import render_template
from flask import request
from flask import url_for
from flask.typing import ResponseReturnValue
from flask_babel import gettext as _
from flask_babel import ngettext
from sqlalchemy import func
from sqlalchemy import select
from wtforms_htmx_components import ComboboxField

from .csrf import csrf
from .forms import ActionForm
from .forms import ClientForm
from .forms import ConfirmImportForm
from .forms import ImportForm
from .forms import PersonaForm
from .forms import RandomPersonaForm
from .forms import ServerForm
from .i18n import preferred_language
from .interaction import current_persona
from .keys import KeyInUse
from .keys import all_keys
from .keys import delete_key
from .keys import public_jwks
from .keys import rotate_key as rotate_signing_key
from .metadata import current_metadata
from .metadata import discovery_urls
from .models import Client
from .models import Consent
from .models import Persona
from .models import SigningKey
from .models import db
from .personas import create_random_persona
from .personas import random_locale_for
from .personas import redraw_avatar as redraw_persona_avatar
from .settings import ENDPOINTS
from .settings import Document
from .settings import InvalidDocument
from .settings import signing_algorithms
from .settings import unsupported_values
from .settings import validate_document
from .snapshot import check_snapshot
from .snapshot import export_snapshot
from .snapshot import import_snapshot
from .store import current_document
from .store import delete_client
from .store import delete_dynamic_clients
from .store import delete_persona
from .store import dynamic_clients
from .store import regenerate_secret as regenerate_client_secret
from .store import renew_initial_access_token as renew_stored_token
from .store import reset_document
from .store import revoke_consent as revoke_stored_consent
from .store import save_document

bp = Blueprint("admin", __name__, url_prefix="/admin/<lang:lang_code>")


@bp.context_processor
def persona_context() -> dict[str, Any]:
    # Functions, so that only the templates that show the persona look it up,
    # and build the forget form with its CSRF token.
    return {
        "current_persona": current_persona,
        "forget_form": lambda: ActionForm(prefix="forget"),
    }


@bp.app_template_filter()
def pretty_json(value: Any) -> str:
    """Format JSON for reading, keeping the order of the keys."""
    return json.dumps(value, indent=2)


def client_rows(document: Document) -> list[tuple[Client, dict[str, list[str]]]]:
    """Return each client with the values that the server does not support."""
    return [
        (client, unsupported_values(client.client_metadata, document))
        for client in db.session.scalars(select(Client).order_by(Client.id))
    ]


@bp.route("/")
def index() -> ResponseReturnValue:
    document = current_document()
    metadata_url, discovery_url = discovery_urls(document)
    return render_template(
        "admin/index.html",
        metadata=current_metadata(document),
        metadata_url=metadata_url,
        discovery_url=discovery_url,
        endpoints=ENDPOINTS,
        client_count=db.session.scalar(select(func.count()).select_from(Client)),
        persona_count=db.session.scalar(select(func.count()).select_from(Persona)),
        warnings=[row for row in client_rows(document) if row[1]],
    )


def preview_of(form: ServerForm) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Return the metadata the form would publish, and the errors."""
    if not form.validate():
        return None, form.errors

    settings = current_document()["settings"]
    document = form.to_document(
        settings["initial_access_token"], settings["pairwise_salt"]
    )
    try:
        validate_document(document)
    except InvalidDocument as error:
        return None, error.errors

    return current_metadata(document), {}


@bp.route("/server", methods=["GET", "POST"])
def server() -> ResponseReturnValue:
    document = current_document()
    form = ServerForm.from_document(document)
    metadata: dict[str, Any] | None = current_metadata()
    errors: dict[str, Any] = {}
    if form.validate_on_submit():
        try:
            save_document(
                form.to_document(
                    document["settings"]["initial_access_token"],
                    document["settings"]["pairwise_salt"],
                )
            )
        except InvalidDocument as error:
            form.add_document_errors(error.errors)
            metadata, errors = None, error.errors
        else:
            flash(_("The server configuration is saved."), "success")
            return redirect(url_for("admin.server"))
    elif request.method == "POST" and not form.mutated:
        metadata, errors = None, form.errors

    settings = document["settings"]
    return render_template(
        "admin/server.html",
        form=form,
        defaults_form=ActionForm(),
        renew_form=ActionForm(prefix="renew"),
        initial_access_token=(
            settings["initial_access_token"]
            if settings["registration"] == "token"
            else None
        ),
        metadata=metadata,
        errors=errors,
    )


@bp.route("/server/initial-access-token", methods=["POST"])
def renew_initial_access_token() -> ResponseReturnValue:
    renew_stored_token()
    flash(_("A new initial access token replaces the old one."), "success")
    return redirect(url_for("admin.server"))


@bp.route("/server/preview", methods=["POST"])
@csrf.exempt
def server_preview() -> ResponseReturnValue:
    """Show the metadata the form would publish. It changes nothing.

    The form checks its own token, and shows the error in the preview.
    """
    form = ServerForm()
    # The text typed in a combobox and not picked is no value yet.
    for field in form:
        if isinstance(field, ComboboxField):
            field.form.query.data = ""

    metadata, errors = preview_of(form)
    return render_template(
        "admin/_metadata_preview.html", metadata=metadata, errors=errors
    )


@bp.route("/server/defaults", methods=["POST"])
def server_defaults() -> ResponseReturnValue:
    reset_document()
    flash(_("The default configuration is restored."), "success")
    return redirect(url_for("admin.server"))


def enabled_algorithms() -> list[str]:
    return signing_algorithms(current_document())


@bp.route("/keys")
def keys() -> ResponseReturnValue:
    enabled = enabled_algorithms()
    signing_keys = all_keys()
    return render_template(
        "admin/keys.html",
        signing_keys=signing_keys,
        enabled=enabled,
        rotate_forms={alg: ActionForm(prefix=f"rotate-{alg}") for alg in enabled},
        delete_forms={
            key.kid: ActionForm(prefix=f"delete-{key.kid}")
            for key in signing_keys
            if not (key.active and key.alg in enabled)
        },
        jwks=public_jwks(),
        jwks_url=url_for("oauth.jwks", _external=True),
    )


@bp.route("/keys/<alg>/rotate", methods=["POST"])
def rotate_key(alg: str) -> ResponseReturnValue:
    if alg not in enabled_algorithms():
        abort(404)

    rotate_signing_key(alg)
    flash(_("A new %(alg)s key is active.", alg=alg), "success")
    return redirect(url_for("admin.keys"))


@bp.route("/keys/<kid>/delete", methods=["POST"])
def remove_key(kid: str) -> ResponseReturnValue:
    key = db.get_or_404(SigningKey, kid)
    try:
        delete_key(key, enabled_algorithms())
    except KeyInUse:
        flash(_("This key is active. Rotate it first."), "error")
    else:
        flash(_("The key is deleted."), "success")

    return redirect(url_for("admin.keys"))


@bp.route("/clients")
def clients() -> ResponseReturnValue:
    rows = client_rows(current_document())
    return render_template(
        "admin/clients.html",
        rows=rows,
        dynamic_count=sum(client.is_dynamic for client, unused in rows),
    )


@bp.route("/dynamic-clients/delete", methods=["GET", "POST"])
def remove_dynamic_clients() -> ResponseReturnValue:
    form = ActionForm()
    client_ids = request.form.getlist("client_id")
    if not form.validate_on_submit() or not client_ids:
        clients = dynamic_clients()
        if not clients:
            return redirect(url_for("admin.clients"))

        return render_template(
            "admin/dynamic_clients_delete.html", form=form, clients=clients
        )

    # Only the clients of the confirmation page: a client may register after it.
    count = delete_dynamic_clients(client_ids)
    flash(
        ngettext(
            "%(num)d dynamic client is deleted.",
            "%(num)d dynamic clients are deleted.",
            count,
        ),
        "success",
    )
    return redirect(url_for("admin.clients"))


@bp.route("/clients/new", methods=["GET", "POST"])
def new_client() -> ResponseReturnValue:
    form = ClientForm(current_document())
    if not form.validate_on_submit():
        return render_template("admin/client.html", form=form, client=None)

    client = form.save_client()
    flash(_("The client is created."), "success")
    return redirect(url_for("admin.edit_client", client_id=client.client_id))


def get_client(client_id: str) -> Client:
    return db.first_or_404(select(Client).filter_by(client_id=client_id))


@bp.route("/clients/<client_id>", methods=["GET", "POST"])
def edit_client(client_id: str) -> ResponseReturnValue:
    client = get_client(client_id)
    form = ClientForm(current_document(), client)
    if not form.validate_on_submit():
        return render_template(
            "admin/client.html",
            form=form,
            client=client,
            regenerate_form=ActionForm(prefix="regenerate"),
            delete_form=ActionForm(prefix="delete"),
            registration_client_uri=url_for(
                "oauth.client_configuration",
                client_id=client.client_id,
                _external=True,
            )
            if client.is_dynamic
            else None,
        )

    form.save_client()
    flash(_("The client is saved."), "success")
    return redirect(url_for("admin.edit_client", client_id=client_id))


@bp.route("/clients/<client_id>/secret", methods=["POST"])
def regenerate_secret(client_id: str) -> ResponseReturnValue:
    client = get_client(client_id)
    if not client.client_secret:
        flash(_("This client has no secret."), "error")
        return redirect(url_for("admin.edit_client", client_id=client_id))

    regenerate_client_secret(client)
    flash(_("The client secret is regenerated."), "success")
    return redirect(url_for("admin.edit_client", client_id=client_id))


@bp.route("/clients/<client_id>/delete", methods=["POST"])
def remove_client(client_id: str) -> ResponseReturnValue:
    client = get_client(client_id)
    delete_client(client)
    flash(_("The client is deleted."), "success")
    return redirect(url_for("admin.clients"))


@bp.route("/personas")
def personas() -> ResponseReturnValue:
    return render_template(
        "admin/personas.html",
        personas=db.session.scalars(select(Persona).order_by(Persona.id)).all(),
        random_form=RandomPersonaForm(
            prefix="random", locale=random_locale_for(preferred_language())
        ),
    )


@bp.route("/personas/new", methods=["GET", "POST"])
def new_persona() -> ResponseReturnValue:
    form = PersonaForm()
    if not form.validate_on_submit():
        return render_template("admin/persona.html", form=form, persona=None)

    persona = form.save_persona()
    flash(_("The persona is created."), "success")
    return redirect(url_for("admin.edit_persona", persona_id=persona.id))


@bp.route("/personas/random", methods=["POST"])
def random_persona() -> ResponseReturnValue:
    form = RandomPersonaForm(prefix="random")
    if not form.validate_on_submit():
        flash(_("Choose a locale from the list."), "error")
        return redirect(url_for("admin.personas"))

    persona = create_random_persona(form.locale.data)
    flash(_("A random persona is created."), "success")
    return redirect(url_for("admin.edit_persona", persona_id=persona.id))


def get_persona(persona_id: int) -> Persona:
    return db.get_or_404(Persona, persona_id)


def revoke_form(consent: Consent) -> ActionForm:
    return ActionForm(prefix=f"revoke-{consent.id}")


@bp.route("/personas/<int:persona_id>", methods=["GET", "POST"])
def edit_persona(persona_id: int) -> ResponseReturnValue:
    persona = get_persona(persona_id)
    form = PersonaForm(persona)
    if not form.validate_on_submit():
        return render_template(
            "admin/persona.html",
            form=form,
            persona=persona,
            avatar_form=ActionForm(prefix="avatar"),
            delete_form=ActionForm(prefix="delete"),
            consents=[(consent, revoke_form(consent)) for consent in persona.consents],
        )

    form.save_persona()
    flash(_("The persona is saved."), "success")
    return redirect(url_for("admin.edit_persona", persona_id=persona_id))


@bp.route("/personas/<int:persona_id>/avatar", methods=["POST"])
def redraw_avatar(persona_id: int) -> ResponseReturnValue:
    persona = get_persona(persona_id)
    redraw_persona_avatar(persona)
    return redirect(url_for("admin.edit_persona", persona_id=persona_id))


@bp.route(
    "/personas/<int:persona_id>/consents/<int:consent_id>/revoke", methods=["POST"]
)
def revoke_consent(persona_id: int, consent_id: int) -> ResponseReturnValue:
    consent = db.first_or_404(
        db.select(Consent).filter_by(id=consent_id, persona_id=persona_id)
    )
    revoke_stored_consent(consent)
    flash(_("The consent is revoked."), "success")
    return redirect(url_for("admin.edit_persona", persona_id=persona_id))


@bp.route("/personas/<int:persona_id>/delete", methods=["POST"])
def remove_persona(persona_id: int) -> ResponseReturnValue:
    persona = get_persona(persona_id)
    delete_persona(persona)
    flash(_("The persona is deleted."), "success")
    return redirect(url_for("admin.personas"))


@bp.route("/snapshot", methods=["GET", "POST"])
def snapshot() -> ResponseReturnValue:
    form = ImportForm()
    if not form.validate_on_submit():
        return render_template("admin/snapshot.html", form=form)

    try:
        data = json.loads(form.file.data.read())
        check_snapshot(data)
    # SnapshotError, and the JSON and decoding errors, are ValueErrors.
    except (ValueError, RecursionError) as error:
        flash(_("This snapshot cannot be imported: %(error)s", error=error), "error")
        return render_template("admin/snapshot.html", form=form)

    confirm = ConfirmImportForm(data={"snapshot": json.dumps(data)})
    return render_template("admin/snapshot_confirm.html", form=confirm, snapshot=data)


@bp.route("/snapshot/confirm", methods=["POST"])
def confirm_import() -> ResponseReturnValue:
    form = ConfirmImportForm()
    try:
        import_snapshot(json.loads(form.snapshot.data or ""))
    except (ValueError, RecursionError) as error:
        flash(_("This snapshot cannot be imported: %(error)s", error=error), "error")
    else:
        flash(_("The snapshot is imported."), "success")

    return redirect(url_for("admin.snapshot"))


@bp.route("/snapshot/export")
def export_snapshot_file() -> ResponseReturnValue:
    response = jsonify(export_snapshot())
    response.headers["Content-Disposition"] = (
        "attachment; filename=auth-server-playground-snapshot.json"
    )
    return response
