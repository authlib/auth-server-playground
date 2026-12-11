import datetime
import functools
import json
import re
import secrets
import time
import uuid
import zoneinfo

from authlib.oauth2.rfc6749 import normalize_response_type
from authlib.oauth2.rfc7591 import ClientMetadataClaims
from authlib.oidc.backchannel import ClientMetadataClaims as BackchannelClaims
from authlib.oidc.registration import ClientMetadataClaims as OIDCClientMetadataClaims
from authlib.oidc.rpinitiated import ClientMetadataClaims as EndSessionClaims
from babel import Locale
from babel import UnknownLocaleError
from babel import localedata
from flask import current_app
from flask import render_template
from flask_babel import get_locale
from flask_babel import lazy_gettext as _
from flask_wtf import FlaskForm
from flask_wtf.file import FileField
from flask_wtf.file import FileRequired
from flask_wtforms_htmx import HtmxFlaskForm
from joserfc.errors import JoseError
from markupsafe import Markup
from wtforms import BooleanField
from wtforms import ButtonField
from wtforms import FieldList
from wtforms import HiddenField
from wtforms import IntegerField
from wtforms import RadioField
from wtforms import SelectField
from wtforms import SelectMultipleField
from wtforms import StringField
from wtforms import SubmitField
from wtforms import TextAreaField
from wtforms import URLField
from wtforms import ValidationError
from wtforms.csrf.core import CSRFTokenField
from wtforms.fields import SelectChoice
from wtforms.fields import SelectFieldBase
from wtforms.meta import clean_key
from wtforms.validators import InputRequired
from wtforms.validators import NumberRange
from wtforms.validators import Optional
from wtforms.widgets import CheckboxInput
from wtforms.widgets import HiddenInput
from wtforms.widgets import ListWidget
from wtforms_htmx.mutations import list_add
from wtforms_htmx.mutations import list_remove
from wtforms_htmx_components import ChipsWidget
from wtforms_htmx_components import ComboboxField
from wtforms_htmx_components import ComboboxMultiField
from wtforms_htmx_components import ComboboxSingleField
from wtforms_htmx_components import NoPendingQuery

from .client_keys import client_key_errors
from .client_metadata import client_metadata_errors
from .client_metadata import grant_type_errors
from .client_metadata import sector_errors
from .client_metadata import subject_type_of
from .models import Client
from .models import Persona
from .models import db
from .models import is_valid_client_id
from .outbound import is_web_url
from .personas import ADDRESS_FIELDS
from .personas import RANDOM_LOCALES
from .personas import STANDARD_CLAIMS
from .personas import STRING_CLAIMS
from .personas import find_by_username
from .personas import is_valid_sub
from .personas import render_avatar
from .settings import AUTH_METHODS
from .settings import CLIENT_JWT_ALGORITHMS
from .settings import ENDPOINTS
from .settings import GRANT_TYPES
from .settings import ID_TOKEN_ALGORITHMS
from .settings import JWT_AUTH_METHODS
from .settings import MAX_LIFETIME
from .settings import OIDC_METADATA
from .settings import OIDC_SETTINGS
from .settings import PKCE_METHODS
from .settings import PROMPT_VALUES
from .settings import REQUEST_OBJECT_ALGORITHMS
from .settings import RESPONSE_MODES
from .settings import RESPONSE_TYPES
from .settings import SUBJECT_TYPES
from .settings import UI_LOCALES
from .settings import USERINFO_ALGORITHMS
from .settings import inactive_keys
from .settings import is_oidc_enabled
from .store import current_document

# The render_kw keys that field_wrapper reads, and that are not HTML attributes.
WRAPPER_DEFAULTS = {
    "group_with": None,
    "hidden": False,
    "list_buttons": None,
    "param": None,
}

BARE_FIELDS = (
    HiddenField,
    CSRFTokenField,
    SubmitField,
    ButtonField,
)


def is_inactive(field):
    """Tell whether the rules of its form hide the field.

    A field with an error stays shown.
    """
    rules = getattr(getattr(field, "_form", None), "inactive_fields", None)
    return rules is not None and not field.errors and field.name in rules()


class BaseForm(HtmxFlaskForm):
    """Form whose fields are rendered through the _field.html template.

    Hidden fields and buttons are rendered bare. A field can declare
    ``render_kw={"group_with": "<button name>"}`` to render that button
    next to its input, and ``render_kw={"param": "<name>"}`` to show the
    protocol parameter it sets after its label.
    """

    def inactive_fields(self):
        """Return the names of the fields that have no effect with the form data."""
        return set()

    class Meta:
        htmx_inline_validation = False

        def render_field(self, field, render_kw):
            # WTForms gives the render_kw of a choices field to each of its
            # options, which are rendered without field_wrapper.
            if isinstance(field, SelectFieldBase._Option) and field.render_kw:
                field.render_kw = {
                    key: value
                    for key, value in field.render_kw.items()
                    if key not in WRAPPER_DEFAULTS
                }

            return super().render_field(field, render_kw)

        def field_wrapper(self, field, render_kw):
            wrapper_kw = {
                key: render_kw.pop(key, default)
                for key, default in WRAPPER_DEFAULTS.items()
            }
            group_with = wrapper_kw["group_with"]
            render_kw = {clean_key(key): value for key, value in render_kw.items()}
            if isinstance(field, BARE_FIELDS):
                return field.widget(field, hidden=wrapper_kw["hidden"], **render_kw)

            field_id = render_kw.get("id", field.id)
            fieldset = isinstance(field.widget, ListWidget)
            combobox = isinstance(field, ComboboxField)
            errors = field.errors
            if isinstance(field, FieldList):
                # A FieldList holds the errors of its rows as lists.
                errors = [
                    error for error in field.errors if not isinstance(error, list)
                ]

            error_id = f"{field_id}-error" if errors else None
            list_buttons = wrapper_kw["list_buttons"]
            buttons = field._form._fields
            # The outer element of a fieldset is not the control. A combobox
            # gives these attributes to its query input.
            if error_id and not fieldset:
                render_kw = {
                    **render_kw,
                    "aria-invalid": "true",
                    "aria-describedby": error_id,
                }

            template = current_app.jinja_env.get_template("_field.html")
            return Markup(
                template.render(
                    field=field,
                    render_kw=render_kw,
                    field_id=field_id,
                    fieldset=fieldset,
                    combobox=combobox,
                    error_id=error_id,
                    errors=errors,
                    is_list=bool(list_buttons),
                    add=buttons.get(list_buttons[0]) if list_buttons else None,
                    remove=buttons.get(list_buttons[1]) if list_buttons else None,
                    hidden=wrapper_kw["hidden"] or is_inactive(field),
                    param=wrapper_kw["param"],
                    button=field._form[group_with] if group_with else None,
                )
            )


class MultiCheckboxField(SelectMultipleField):
    """A list of checkboxes."""

    widget = ListWidget(prefix_label=False)
    option_widget = CheckboxInput()


class SelectPersonaForm(BaseForm):
    persona = RadioField(_("Persona"), coerce=int, validators=[InputRequired()])
    select = SubmitField(_("Continue as this persona"))


class EndSessionForm(FlaskForm):
    confirm = SubmitField(_("Log out"))


class ConsentForm(FlaskForm):
    persona_id = IntegerField(widget=HiddenInput())
    accept = SubmitField(_("Accept"))
    deny = SubmitField(_("Deny"))


def remove_label(label):
    """Return the accessible name of the remove button of a chip."""
    return str(_("Remove %(value)s", value=label))


#: Refuse the text typed in a combobox and not picked.
refuse_pending_query = NoPendingQuery(
    message=_("Choose a suggestion or clear the text.")
)

#: The syntax of a scope-token (RFC 6749 §3.3).
SCOPE_TOKEN_PATTERN = re.compile(r"[\x21\x23-\x5B\x5D-\x7E]+")

#: The scopes that the server form suggests (OIDC Core §5.4 and §11).
STANDARD_SCOPES = ["openid", "profile", "email", "address", "phone", "offline_access"]


def scope_syntax(stored_scopes):
    """Build a validator of the scope syntax.

    The scopes that ``stored_scopes(form)`` returns skip the check.
    """

    def check(form, field):
        stored = stored_scopes(form)
        bad = [
            scope
            for scope in field.data or []
            if scope not in stored and not SCOPE_TOKEN_PATTERN.fullmatch(scope)
        ]
        if bad:
            raise ValidationError(
                _(
                    'Invalid scopes: %(scopes)s. A scope has no space, no " and no \\.',
                    scopes=", ".join(bad),
                )
            )

    return check


def server_scopes(form):
    """Return the scopes stored in the server document."""
    return current_document()["metadata"]["scopes_supported"]


def client_scopes(form):
    """Return the scopes of the server, and the scopes stored on the client.

    The combobox suggests the scopes of the server, whatever their syntax.
    """
    server = form.document["metadata"]["scopes_supported"]
    if form.client is None:
        return server

    return [*server, *(form.client.client_metadata.get("scope") or "").split()]


def rank_matches(values, query, key=str):
    """Put the exact match first, then the values that start with the query.

    Each group keeps the order of the values.
    """
    return sorted(
        values,
        key=lambda value: (key(value) != query, not key(value).startswith(query)),
    )


def scope_choices(query, scopes):
    """Return the scopes that hold the query, in any case, exact match first.

    Per RFC 6749 §3.3, scopes are case-sensitive: the combobox still offers
    to add the query in its own case.
    """
    query = query.lower()
    matches = [scope for scope in scopes if query in scope.lower()]
    return [
        SelectChoice(scope, scope)
        for scope in rank_matches(matches, query, key=str.lower)
    ]


def suggest_standard_scopes(query, form):
    """Suggest the standard scopes."""
    return scope_choices(query, STANDARD_SCOPES)


def suggest_scopes(query, form):
    """Suggest the scopes of the server."""
    # The combobox may call it before the form has its document.
    return scope_choices(query, current_document()["metadata"]["scopes_supported"])


def render_oidc_section(form, source, target):
    """Render the OpenID Connect section of the server form."""
    return render_template("admin/_server_oidc.html", form=form)


class ServerForm(BaseForm):
    issuer = URLField(
        _("Issuer"),
        validators=[Optional()],
        description=_("Leave empty to use the URL of each request."),
        render_kw={"param": "issuer"},
    )
    grant_types_supported = MultiCheckboxField(
        _("Grant types"),
        choices=[SelectChoice(grant, grant) for grant in GRANT_TYPES],
        render_kw={"param": "grant_types_supported"},
    )
    response_types_supported = MultiCheckboxField(
        _("Response types"),
        choices=[SelectChoice(value, value) for value in RESPONSE_TYPES],
        description=_(
            "Each response type needs its grant types. "
            "The types other than code and token need OpenID Connect."
        ),
        render_kw={"param": "response_types_supported"},
    )
    response_modes_supported = MultiCheckboxField(
        _("Response modes"),
        choices=[SelectChoice(value, value) for value in RESPONSE_MODES],
        description=_("The form_post page needs JavaScript in the browser."),
        render_kw={"param": "response_modes_supported"},
    )
    token_endpoint_auth_methods_supported = MultiCheckboxField(
        _("Client authentication methods"),
        choices=[SelectChoice(method, method) for method in AUTH_METHODS],
        render_kw={"param": "token_endpoint_auth_methods_supported"},
    )
    token_endpoint_auth_signing_alg_values_supported = MultiCheckboxField(
        _("Client assertion signing algorithms"),
        choices=[SelectChoice(alg, alg) for alg in CLIENT_JWT_ALGORITHMS],
        description=_("For private_key_jwt and client_secret_jwt."),
        render_kw={"param": "token_endpoint_auth_signing_alg_values_supported"},
    ).triggered_by(
        [
            "token_endpoint_auth_methods_supported",
            "revocation_enabled",
            "revocation_endpoint_auth_methods_supported",
        ],
        on="change",
    )
    code_challenge_methods_supported = MultiCheckboxField(
        _("PKCE methods"),
        choices=[SelectChoice(method, method) for method in PKCE_METHODS],
        description=_("Leave all unchecked to disable PKCE."),
        render_kw={"param": "code_challenge_methods_supported"},
    )
    pkce_required = RadioField(
        _("PKCE is required for"),
        choices=[
            SelectChoice("all", _("All clients")),
            SelectChoice("public", _("Public clients only")),
        ],
    ).triggered_by("code_challenge_methods_supported", on="change")
    access_token_lifetime = IntegerField(
        _("Access token lifetime"),
        validators=[InputRequired(), NumberRange(min=1, max=MAX_LIFETIME)],
        description=_("In seconds."),
    )
    refresh_token_lifetime = IntegerField(
        _("Refresh token lifetime"),
        validators=[InputRequired(), NumberRange(min=1, max=MAX_LIFETIME)],
        description=_("In seconds."),
    )
    authorization_response_iss_parameter_supported = BooleanField(
        _("Send the issuer in the authorization responses"),
        description=_(
            "The iss parameter of RFC 9207. It protects the clients against mix-up attacks."
        ),
        render_kw={
            "role": "switch",
            "param": "authorization_response_iss_parameter_supported",
        },
    ).triggered_by("grant_types_supported", on="change")
    refresh_token_rotation = BooleanField(
        _("Issue a new refresh token on each refresh"),
        render_kw={"role": "switch"},
    ).triggered_by("grant_types_supported", on="change")
    revocation_enabled = BooleanField(
        _("Token revocation endpoint"),
        render_kw={"role": "switch", "param": "revocation_endpoint"},
    )
    revocation_endpoint_auth_methods_supported = MultiCheckboxField(
        _("Revocation authentication methods"),
        choices=[SelectChoice(method, method) for method in AUTH_METHODS],
        description=_("The client authentication methods of the revocation endpoint."),
        render_kw={"param": "revocation_endpoint_auth_methods_supported"},
    ).triggered_by("revocation_enabled", on="change")
    end_session_enabled = BooleanField(
        _("End session endpoint"),
        description=_("RP-Initiated Logout. Needs OpenID Connect."),
        render_kw={"role": "switch", "param": "end_session_endpoint"},
    )
    backchannel_logout_enabled = BooleanField(
        _("Back-channel logout"),
        description=_("Notify the clients when a session ends. Needs OpenID Connect."),
        render_kw={"role": "switch", "param": "backchannel_logout_supported"},
    )
    scopes_supported = ComboboxMultiField(
        _("Scopes"),
        suggest=suggest_standard_scopes,
        allow_custom_value=True,
        custom_value_case_sensitive=True,
        custom_value_label=lambda query: str(_('Add "%(scope)s"', scope=query)),
        search_label=_("Search"),
        remove_label=remove_label,
        description=_("Leave empty to accept any scope."),
        validators=[refuse_pending_query, scope_syntax(server_scopes)],
        render_kw={"param": "scopes_supported"},
    ).triggers("#oidc-section", render_oidc_section, on="combobox:change")
    id_token_signing_alg_values_supported = MultiCheckboxField(
        _("ID token signing algorithms"),
        choices=[SelectChoice(alg, alg) for alg in ID_TOKEN_ALGORITHMS],
        description=_("RS256 is required."),
        render_kw={"param": "id_token_signing_alg_values_supported"},
    )
    subject_types_supported = MultiCheckboxField(
        _("Subject types"),
        choices=[SelectChoice(value, value) for value in SUBJECT_TYPES],
        description=_("A pairwise client gets its own sub for each persona."),
        render_kw={"param": "subject_types_supported"},
    )
    userinfo_signing_alg_values_supported = MultiCheckboxField(
        _("UserInfo signing algorithms"),
        choices=[SelectChoice(alg, alg) for alg in USERINFO_ALGORITHMS],
        description=_("Leave all unchecked to answer in JSON only."),
        render_kw={"param": "userinfo_signing_alg_values_supported"},
    )
    id_token_lifetime = IntegerField(
        _("ID token lifetime"),
        validators=[InputRequired(), NumberRange(min=1, max=MAX_LIFETIME)],
        description=_("In seconds."),
    )
    request_object_signing_alg_values_supported = MultiCheckboxField(
        _("Request object signing algorithms"),
        choices=[SelectChoice(alg, alg) for alg in REQUEST_OBJECT_ALGORITHMS],
        render_kw={"param": "request_object_signing_alg_values_supported"},
    )
    require_signed_request_object = BooleanField(
        _("Refuse unsigned request objects"),
        render_kw={"role": "switch", "param": "require_signed_request_object"},
    )
    claims_parameter_supported = BooleanField(
        _("Accept the claims parameter"),
        render_kw={"role": "switch", "param": "claims_parameter_supported"},
    )
    request_parameter_supported = BooleanField(
        _("Accept the request parameter"),
        render_kw={"role": "switch", "param": "request_parameter_supported"},
    )
    request_uri_parameter_supported = BooleanField(
        _("Accept the request_uri parameter"),
        description=_("The server fetches the request object at this URL."),
        render_kw={"role": "switch", "param": "request_uri_parameter_supported"},
    )
    require_request_uri_registration = BooleanField(
        _("Accept registered request URIs only"),
        render_kw={"role": "switch", "param": "require_request_uri_registration"},
    ).triggered_by("request_uri_parameter_supported", on="change")
    prompt_values_supported = MultiCheckboxField(
        _("Prompt values"),
        choices=[SelectChoice(value, value) for value in PROMPT_VALUES],
        description=_("Other values get an invalid_request error."),
        render_kw={"param": "prompt_values_supported"},
    )
    ui_locales_supported = MultiCheckboxField(
        _("Interface languages"),
        choices=[SelectChoice(locale, locale) for locale in UI_LOCALES],
        description=_("The languages that ui_locales can select."),
        render_kw={"param": "ui_locales_supported"},
    )
    registration = RadioField(
        _("Dynamic client registration"),
        choices=[
            SelectChoice("disabled", _("Disabled")),
            SelectChoice("open", _("Open to any client")),
            SelectChoice("token", _("With an initial access token")),
        ],
        render_kw={"param": "registration_endpoint"},
    )
    outbound_private_addresses = BooleanField(
        _("Fetch client URLs at private addresses"),
        description=_("Such as jwks_uri. Private, loopback and link-local addresses."),
        render_kw={"role": "switch"},
    )
    save = SubmitField(_("Save"))

    SETTINGS = (
        "pkce_required",
        "access_token_lifetime",
        "refresh_token_lifetime",
        "refresh_token_rotation",
        "revocation_enabled",
        "end_session_enabled",
        "backchannel_logout_enabled",
        "id_token_lifetime",
        "registration",
        "outbound_private_addresses",
    )

    @classmethod
    def from_document(cls, document):
        data = {**document["metadata"], **document["settings"]}
        data["issuer"] = data["issuer"] or ""
        return cls(data=data)

    def to_document(self, initial_access_token, pairwise_salt):
        """Return the document of the form.

        The token mode gets a new initial access token if it has none.
        """
        document = self.draft_document()
        settings = document["settings"]
        if settings["registration"] == "token" and not initial_access_token:
            initial_access_token = secrets.token_urlsafe(32)

        settings["initial_access_token"] = initial_access_token
        settings["pairwise_salt"] = pairwise_salt
        return document

    def document_metadata(self):
        """Return the metadata of the form."""
        return {
            "issuer": self.issuer.data or None,
            "scopes_supported": list(self.scopes_supported.data or []),
            "response_types_supported": self.response_types_supported.data,
            "response_modes_supported": self.response_modes_supported.data,
            "grant_types_supported": self.grant_types_supported.data,
            "token_endpoint_auth_methods_supported": (
                self.token_endpoint_auth_methods_supported.data
            ),
            "token_endpoint_auth_signing_alg_values_supported": (
                self.token_endpoint_auth_signing_alg_values_supported.data
            ),
            "code_challenge_methods_supported": (
                self.code_challenge_methods_supported.data
            ),
            "id_token_signing_alg_values_supported": (
                self.id_token_signing_alg_values_supported.data
            ),
            "subject_types_supported": self.subject_types_supported.data,
            "userinfo_signing_alg_values_supported": (
                self.userinfo_signing_alg_values_supported.data
            ),
            "request_object_signing_alg_values_supported": (
                self.request_object_signing_alg_values_supported.data
            ),
            "require_signed_request_object": self.require_signed_request_object.data,
            "prompt_values_supported": self.prompt_values_supported.data,
            "ui_locales_supported": self.ui_locales_supported.data,
            "claims_parameter_supported": self.claims_parameter_supported.data,
            "request_parameter_supported": self.request_parameter_supported.data,
            "request_uri_parameter_supported": (
                self.request_uri_parameter_supported.data
            ),
            "authorization_response_iss_parameter_supported": (
                self.authorization_response_iss_parameter_supported.data
            ),
            "require_request_uri_registration": (
                self.require_request_uri_registration.data
            ),
            "revocation_endpoint_auth_methods_supported": (
                self.revocation_endpoint_auth_methods_supported.data
            ),
        }

    def draft_document(self):
        """Return the document of the form data, without the secrets."""
        return {
            "metadata": self.document_metadata(),
            "settings": {name: self[name].data for name in self.SETTINGS},
        }

    def oidc_section_hidden(self):
        """Hide the OpenID Connect section without openid, unless a field in it has an error."""
        if is_oidc_enabled(self.draft_document()):
            return False

        return not any(
            self[name].errors
            for name in (*OIDC_METADATA, *OIDC_SETTINGS)
            if name in self._fields
        )

    def inactive_fields(self):
        return inactive_keys(self.draft_document())

    def add_document_errors(self, errors):
        """Show the errors of the document on their fields, or on the form."""
        for key, message in errors.items():
            # The endpoint URLs are built from the issuer: its own error is enough.
            if key in ENDPOINTS and "issuer" in errors:
                continue

            name = "issuer" if key in ENDPOINTS else key
            if name in self._fields:
                self[name].errors = [*self[name].errors, message]
            else:
                self.form_errors.append(message)


class ActionForm(FlaskForm):
    """A form with only a CSRF token, for the buttons that change data."""

    submit = SubmitField()


def list_values(field):
    """Return the non-empty rows of a list field."""
    return [value.strip() for value in field.data if value and value.strip()]


def unsigned_id_token_error(metadata):
    """Tell whether Authlib refuses the ID token algorithm of the client.

    Per OIDC Registration §2, none only fits a client without ID token from
    the authorization endpoint. Authlib applies this rule at registration.
    """
    claims = OIDCClientMetadataClaims(
        {
            "id_token_signed_response_alg": metadata.get(
                "id_token_signed_response_alg"
            ),
            "response_types": metadata.get("response_types", []),
        },
        {},
    )
    try:
        claims.validate_id_token_signed_response_alg()
    except JoseError:
        return True

    return False


def post_logout_uri_error(metadata):
    """Tell whether Authlib refuses the post-logout redirect URIs of the client.

    Per RP-Initiated §3.1, a public client uses https only.
    """
    claims = EndSessionClaims(
        {
            "post_logout_redirect_uris": metadata.get("post_logout_redirect_uris"),
            "token_endpoint_auth_method": metadata.get("token_endpoint_auth_method"),
        },
        {},
    )
    try:
        claims.validate()
    except JoseError:
        return True

    return False


def backchannel_uri_error(metadata):
    """Tell whether Authlib refuses the back-channel logout URI of the client.

    Per Back-Channel §2.2, the URI has no fragment, and a public client uses
    https only.
    """
    claims = BackchannelClaims(
        {
            "backchannel_logout_uri": metadata.get("backchannel_logout_uri"),
            "token_endpoint_auth_method": metadata.get("token_endpoint_auth_method"),
        },
        {},
    )
    try:
        claims.validate()
    except JoseError:
        return True

    return False


def check_url(form, field):
    if field.data and not is_web_url(field.data):
        raise ValidationError(_("This is not an http or https URL."))


def check_redirect_uri(form, field):
    # Redirection endpoints have no fragment (RFC 6749 §3.1.2).
    if field.data and (not is_web_url(field.data) or "#" in field.data):
        raise ValidationError(_("Use an http or https URL without fragment."))


def normalized_types(response_types):
    """Return the response types with their values sorted, without duplicates.

    Per RFC 6749 §3.1.1, the order of the values does not matter.
    """
    return list(dict.fromkeys(map(normalize_response_type, response_types)))


def with_stored(values, stored):
    """Return the known values, followed by the stored values that are unknown."""
    return [*values, *(value for value in stored if value not in values)]


def marked_choices(values, supported):
    """Return the choices, marking the values that the server does not support."""
    return [
        SelectChoice(
            value,
            value
            if value in supported
            else Markup("{} <mark>{}</mark>").format(
                value, _("not supported by the server")
            ),
        )
        for value in values
    ]


def marked_options(values, supported):
    """Return select options, writing out the values that the server does not support."""
    # A select option holds text only, so the mark is written out.
    # A lazy string counts as safe markup: str() gets the stored value escaped.
    return [
        SelectChoice(
            value,
            value
            if value in supported
            else str(_("%(value)s (not supported by the server)", value=value)),
        )
        for value in values
    ]


class ScopeChipsWidget(ChipsWidget):
    """Chips that mark the scopes the server does not support."""

    def __init__(self, supported):
        super().__init__()
        self.supported = supported

    def render_chip_label(self, field, value, label):
        if not self.supported or value in self.supported:
            return label

        return Markup("{} <mark>{}</mark>").format(
            label, _("not supported by the server")
        )


class ClientForm(BaseForm):
    client_id = StringField(
        _("Client ID"),
        description=_("Leave empty to generate one. Letters, digits, and . _ ~ -"),
        filters=[lambda value: value.strip() if value else value],
        render_kw={"param": "client_id"},
    )
    client_name = StringField(_("Name"), render_kw={"param": "client_name"})
    client_uri = URLField(
        _("Home page"), validators=[check_url], render_kw={"param": "client_uri"}
    )
    logo_uri = URLField(
        _("Logo"), validators=[check_url], render_kw={"param": "logo_uri"}
    )
    redirect_uris = FieldList(
        URLField(validators=[check_redirect_uri]),
        _("Redirect URIs"),
        min_entries=1,
        render_kw={
            "param": "redirect_uris",
            "list_buttons": ("add_redirect_uri", "remove_redirect_uri"),
        },
    )
    add_redirect_uri = ButtonField(_("Add")).triggers("redirect_uris", list_add)
    remove_redirect_uri = ButtonField(_("Remove")).triggers(
        "redirect_uris", list_remove
    )
    grant_types = MultiCheckboxField(
        _("Grant types"), render_kw={"param": "grant_types"}
    )
    response_types = MultiCheckboxField(
        _("Response types"), render_kw={"param": "response_types"}
    )
    scope = ComboboxMultiField(
        _("Scopes"),
        suggest=suggest_scopes,
        allow_custom_value=True,
        custom_value_case_sensitive=True,
        custom_value_label=lambda query: str(_('Add "%(scope)s"', scope=query)),
        search_label=_("Search"),
        remove_label=remove_label,
        validators=[refuse_pending_query, scope_syntax(client_scopes)],
        render_kw={"param": "scope"},
    )
    token_endpoint_auth_method = SelectField(
        _("Authentication method"),
        render_kw={"param": "token_endpoint_auth_method"},
    )
    token_endpoint_auth_signing_alg = SelectField(
        _("Client assertion signing algorithm"),
        render_kw={"param": "token_endpoint_auth_signing_alg"},
    ).triggered_by("token_endpoint_auth_method", on="change")
    jwks_uri = URLField(
        _("Key set URL"), validators=[check_url], render_kw={"param": "jwks_uri"}
    )
    jwks = TextAreaField(
        _("Keys"),
        description=_("A JSON Web Key Set of public keys."),
        render_kw={"param": "jwks", "rows": 4},
    )
    contacts = FieldList(
        StringField(),
        _("Contacts"),
        min_entries=1,
        render_kw={
            "param": "contacts",
            "list_buttons": ("add_contact", "remove_contact"),
        },
    )
    add_contact = ButtonField(_("Add")).triggers("contacts", list_add)
    remove_contact = ButtonField(_("Remove")).triggers("contacts", list_remove)
    tos_uri = URLField(
        _("Terms of service"), validators=[check_url], render_kw={"param": "tos_uri"}
    )
    policy_uri = URLField(
        _("Privacy policy"),
        validators=[check_url],
        render_kw={"param": "policy_uri"},
    )
    id_token_signed_response_alg = SelectField(
        _("ID token signing algorithm"),
        render_kw={"param": "id_token_signed_response_alg"},
    )
    userinfo_signed_response_alg = SelectField(
        _("UserInfo signing algorithm"),
        render_kw={"param": "userinfo_signed_response_alg"},
    )
    subject_type = SelectField(_("Subject type"), render_kw={"param": "subject_type"})
    sector_identifier_uri = URLField(
        _("Sector identifier URI"),
        validators=[check_url],
        description=_(
            "An https URL that lists the redirect URIs. "
            "Its host is the sector of pairwise subjects."
        ),
        render_kw={"param": "sector_identifier_uri"},
    ).triggered_by("subject_type", on="change")
    default_max_age = IntegerField(
        _("Maximum authentication age"),
        validators=[Optional(), NumberRange(min=0)],
        description=_("In seconds. Leave empty for no limit."),
        render_kw={"param": "default_max_age"},
    )
    request_object_signing_alg = SelectField(
        _("Request object signing algorithm"),
        render_kw={"param": "request_object_signing_alg"},
    )
    require_signed_request_object = BooleanField(
        _("Refuse unsigned request objects"),
        render_kw={"role": "switch", "param": "require_signed_request_object"},
    )
    request_uris = FieldList(
        URLField(),
        _("Request URIs"),
        min_entries=1,
        description=_("The URLs of the request objects."),
        render_kw={
            "param": "request_uris",
            "list_buttons": ("add_request_uri", "remove_request_uri"),
        },
    )
    add_request_uri = ButtonField(_("Add")).triggers("request_uris", list_add)
    remove_request_uri = ButtonField(_("Remove")).triggers("request_uris", list_remove)
    post_logout_redirect_uris = FieldList(
        URLField(validators=[check_redirect_uri]),
        _("Post-logout redirect URIs"),
        min_entries=1,
        description=_("The end session endpoint redirects only to these URIs."),
        render_kw={
            "param": "post_logout_redirect_uris",
            "list_buttons": ("add_post_logout_uri", "remove_post_logout_uri"),
        },
    )
    add_post_logout_uri = ButtonField(_("Add")).triggers(
        "post_logout_redirect_uris", list_add
    )
    remove_post_logout_uri = ButtonField(_("Remove")).triggers(
        "post_logout_redirect_uris", list_remove
    )
    backchannel_logout_uri = StringField(
        _("Back-channel logout URI"),
        validators=[check_url],
        description=_("The server posts a logout token there when a session ends."),
        render_kw={"param": "backchannel_logout_uri"},
    )
    backchannel_logout_session_required = BooleanField(
        _("Requires a session ID"),
        render_kw={"role": "switch", "param": "backchannel_logout_session_required"},
    ).triggered_by("backchannel_logout_uri", on="input delay:300ms")
    save = SubmitField(_("Save"))

    OIDC_METADATA = (
        "id_token_signed_response_alg",
        "userinfo_signed_response_alg",
        "subject_type",
        "sector_identifier_uri",
        "default_max_age",
        "request_object_signing_alg",
    )
    TEXT_METADATA = (
        "client_name",
        "client_uri",
        "logo_uri",
        "token_endpoint_auth_method",
        "token_endpoint_auth_signing_alg",
        "jwks_uri",
        "tos_uri",
        "policy_uri",
    )
    #: The messages of the errors that client_key_errors returns.
    KEY_ERRORS = {
        "jwks": _("private_key_jwt needs keys: fill the keys or the key set URL."),
        "jwks_uri": _("Use an https URL."),
        "token_endpoint_auth_signing_alg": _(
            "This algorithm does not fit the authentication method."
        ),
    }

    #: The messages of the errors that client_metadata_errors returns.
    RULE_ERRORS = {
        "request_uris": _("Each request URI must be an https URL."),
        "sector_identifier_uri": _("Use an https URL."),
        "redirect_uris": _(
            "A pairwise client without sector identifier URI needs all its "
            "redirect URIs on one host."
        ),
    }
    #: The messages of the errors that grant_type_errors returns.
    GRANT_TYPE_ERRORS = {
        "response_types": _(
            "Each response type needs its grants: code needs authorization_code, "
            "id_token and token need implicit, the hybrid types need both."
        ),
        "grant_types": _(
            "authorization_code and implicit each need a response type that uses them."
        ),
    }

    def inactive_fields(self):
        inactive = set()
        if self.token_endpoint_auth_method.data not in JWT_AUTH_METHODS:
            inactive.add("token_endpoint_auth_signing_alg")

        if not self.oidc:
            return inactive

        subject_type = {"subject_type": self.subject_type.data}
        if subject_type_of(subject_type, self.document["metadata"]) != "pairwise":
            inactive.add("sector_identifier_uri")

        if not self.backchannel_logout_uri.data:
            inactive.add("backchannel_logout_session_required")

        return inactive

    def __init__(self, document, client=None, **kwargs):
        if client is not None:
            data = dict(client.client_metadata)
            for name in (
                "redirect_uris",
                "contacts",
                "request_uris",
                "post_logout_redirect_uris",
            ):
                data.setdefault(name, [])

            data["response_types"] = normalized_types(data.get("response_types", []))
            data["scope"] = (data.get("scope") or "").split()
            data["jwks"] = (
                json.dumps(data["jwks"], indent=2) if data.get("jwks") else ""
            )
            kwargs["data"] = data

        super().__init__(**kwargs)
        self.client = client
        self.document = document
        self.scope.form.value.widget = ScopeChipsWidget(
            document["metadata"]["scopes_supported"]
        )
        if client is not None:
            del self.client_id

        # Values stored by an import or another tool stay available.
        stored = client.client_metadata if client is not None else {}
        metadata = document["metadata"]
        self.grant_types.choices = marked_choices(
            with_stored(GRANT_TYPES, stored.get("grant_types", [])),
            metadata["grant_types_supported"],
        )
        supported_types = metadata["response_types_supported"]
        self.response_types.choices = marked_choices(
            with_stored(
                supported_types, normalized_types(stored.get("response_types", []))
            ),
            supported_types,
        )
        methods = with_stored(
            AUTH_METHODS, [client.token_endpoint_auth_method] if client else []
        )
        self.token_endpoint_auth_method.choices = marked_options(
            methods, metadata["token_endpoint_auth_methods_supported"]
        )
        auth_alg = stored.get("token_endpoint_auth_signing_alg")
        self.token_endpoint_auth_signing_alg.choices = [
            SelectChoice("", _("Any algorithm of the server")),
            *marked_options(
                with_stored(CLIENT_JWT_ALGORITHMS, [auth_alg] if auth_alg else []),
                metadata["token_endpoint_auth_signing_alg_values_supported"],
            ),
        ]

        self.oidc = is_oidc_enabled(document)
        if not self.oidc:
            del self.id_token_signed_response_alg
            del self.userinfo_signed_response_alg
            del self.subject_type
            del self.sector_identifier_uri
            del self.default_max_age
            del self.request_object_signing_alg
            del self.require_signed_request_object
            del self.request_uris
            del self.add_request_uri
            del self.remove_request_uri
            del self.post_logout_redirect_uris
            del self.add_post_logout_uri
            del self.remove_post_logout_uri
            del self.backchannel_logout_uri
            del self.backchannel_logout_session_required
            return

        supported = metadata["id_token_signing_alg_values_supported"]
        stored_alg = stored.get("id_token_signed_response_alg")
        algorithms = with_stored(supported, [stored_alg] if stored_alg else [])
        self.id_token_signed_response_alg.choices = [
            SelectChoice("", _("Default (RS256)")),
            *marked_options(algorithms, supported),
        ]
        userinfo_supported = metadata["userinfo_signing_alg_values_supported"]
        userinfo_alg = stored.get("userinfo_signed_response_alg")
        self.userinfo_signed_response_alg.choices = [
            SelectChoice("", _("Unsigned JSON")),
            *marked_options(
                with_stored(userinfo_supported, [userinfo_alg] if userinfo_alg else []),
                userinfo_supported,
            ),
        ]
        subject_types = metadata["subject_types_supported"]
        subject_type = stored.get("subject_type")
        self.subject_type.choices = [
            SelectChoice(
                "", _("Default (%(type)s)", type=subject_type_of({}, metadata))
            ),
            *marked_options(
                with_stored(subject_types, [subject_type] if subject_type else []),
                subject_types,
            ),
        ]
        request_alg = stored.get("request_object_signing_alg")
        self.request_object_signing_alg.choices = [
            SelectChoice("", _("Any algorithm of the server")),
            *marked_options(
                with_stored(
                    REQUEST_OBJECT_ALGORITHMS, [request_alg] if request_alg else []
                ),
                metadata["request_object_signing_alg_values_supported"],
            ),
        ]

    def validate_client_id(self, field):
        if not field.data:
            return

        if not is_valid_client_id(field.data):
            raise ValidationError(
                _("Use 1 to 48 letters, digits, and . _ ~ - characters.")
            )

        if Client.query.filter_by(client_id=field.data).count():
            raise ValidationError(_("A client already uses this ID."))

    def validate_jwks(self, field):
        if not (field.data or "").strip():
            return

        try:
            value = json.loads(field.data)
        except json.JSONDecodeError as error:
            raise ValidationError(str(error)) from None

        if self.jwks_uri.data:
            raise ValidationError(_("Fill the keys or the key set URL, not both."))

        try:
            ClientMetadataClaims({"jwks": value}, {}).validate_jwks()
        except JoseError:
            raise ValidationError(_("Use a JSON Web Key Set of public keys.")) from None

    def validate(self, extra_validators=None):
        if not super().validate(extra_validators):
            return False

        metadata = self.client_metadata()
        key_errors = client_key_errors(metadata)
        for key in key_errors:
            self[key].errors.append(self.KEY_ERRORS[key])

        # The rules of client_metadata_errors apply to OpenID Connect keys, and
        # the form hides their fields without OpenID Connect. The sector
        # identifier URI is fetched only with OpenID Connect.
        rule_errors = (
            client_metadata_errors(metadata, self.document["metadata"])
            if self.oidc
            else {}
        )
        for key in rule_errors:
            self[key].errors.append(self.RULE_ERRORS[key])

        type_errors = grant_type_errors(metadata)
        for key in type_errors:
            self[key].errors.append(self.GRANT_TYPE_ERRORS[key])

        alg_error = self.oidc and unsigned_id_token_error(metadata)
        if alg_error:
            self.id_token_signed_response_alg.errors.append(
                _(
                    "An ID token from the authorization endpoint is signed: "
                    "none only fits the response types without id_token."
                )
            )

        logout_error = self.oidc and post_logout_uri_error(metadata)
        if logout_error:
            self.post_logout_redirect_uris.errors.append(
                _("Each URI must be a valid URL. A public client needs https URLs.")
            )

        backchannel_error = self.oidc and backchannel_uri_error(metadata)
        if backchannel_error:
            self.backchannel_logout_uri.errors.append(
                _(
                    "Must be a valid URL without a fragment. "
                    "A public client needs an https URL."
                )
            )

        if (
            key_errors
            or rule_errors
            or type_errors
            or alg_error
            or logout_error
            or backchannel_error
        ):
            return False

        if not self.oidc:
            return True

        # After the other rules: it makes a request.
        allow_private = self.document["settings"]["outbound_private_addresses"]
        previous = self.client.client_metadata if self.client else None
        errors = sector_errors(
            metadata, allow_private_addresses=allow_private, previous=previous
        )
        for message in errors.values():
            self.sector_identifier_uri.errors.append(
                _(
                    "The sector identifier document is refused: %(reason)s",
                    reason=message,
                )
            )

        return not errors

    def client_metadata(self):
        """Return the metadata of the client, updated with the form.

        The metadata the form has no field for are kept.
        """
        metadata = dict(self.client.client_metadata) if self.client else {}
        for name in self.TEXT_METADATA:
            metadata.pop(name, None)
            if self[name].data:
                metadata[name] = self[name].data

        metadata.pop("scope", None)
        if self.scope.data:
            metadata["scope"] = " ".join(self.scope.data)

        metadata.pop("jwks", None)
        if (self.jwks.data or "").strip():
            metadata["jwks"] = json.loads(self.jwks.data)

        metadata["redirect_uris"] = list_values(self.redirect_uris)
        metadata["contacts"] = list_values(self.contacts)
        metadata["grant_types"] = self.grant_types.data
        metadata["response_types"] = self.response_types.data
        if not self.oidc:
            return metadata

        for name in self.OIDC_METADATA:
            metadata.pop(name, None)
            if self[name].data not in (None, ""):
                metadata[name] = self[name].data

        metadata.pop("require_signed_request_object", None)
        if self.require_signed_request_object.data:
            metadata["require_signed_request_object"] = True

        metadata.pop("request_uris", None)
        if uris := list_values(self.request_uris):
            metadata["request_uris"] = uris

        metadata.pop("post_logout_redirect_uris", None)
        if uris := list_values(self.post_logout_redirect_uris):
            metadata["post_logout_redirect_uris"] = uris

        metadata.pop("backchannel_logout_uri", None)
        if self.backchannel_logout_uri.data:
            metadata["backchannel_logout_uri"] = self.backchannel_logout_uri.data

        metadata.pop("backchannel_logout_session_required", None)
        if self.backchannel_logout_session_required.data:
            metadata["backchannel_logout_session_required"] = True

        return metadata

    def save_client(self):
        """Create or update the client, and return it."""
        client = self.client
        if client is None:
            client = Client(
                client_id=self.client_id.data or secrets.token_urlsafe(18),
                client_id_issued_at=int(time.time()),
            )
            db.session.add(client)

        client.set_client_metadata(self.client_metadata())
        client.update_secret()
        db.session.commit()
        return client


#: The forms of a birthdate: a full date, a year, or a day without year (OIDC Core §5.1).
BIRTHDATE_PATTERN = re.compile(r"\d{4}(-\d{2}-\d{2})?")


@functools.cache
def time_zones():
    return sorted(zoneinfo.available_timezones())


@functools.cache
def locales():
    return sorted(tag.replace("_", "-") for tag in localedata.locale_identifiers())


def build_locale_label(tag, ui_locale):
    """Return the tag with the name of its locale in the interface language.

    For example, fr-FR — French (France) in English.
    """
    try:
        name = Locale.parse(tag, sep="-").get_display_name(ui_locale)
    except (ValueError, UnknownLocaleError):
        return tag

    return f"{tag} — {name}" if name else tag


@functools.cache
def locale_labels(ui_locale):
    """Return the label of each known locale tag in the interface language."""
    return {tag: build_locale_label(tag, ui_locale) for tag in locales()}


def locale_label(tag):
    """Return the label of a locale tag. An unknown tag is not cached."""
    ui_locale = str(get_locale())
    labels = locale_labels(ui_locale)
    return labels[tag] if tag in labels else build_locale_label(tag, ui_locale)


def suggest_time_zones(query, form):
    """Suggest the time zones whose name holds the query."""
    query = query.lower()
    zones = [zone for zone in time_zones() if query in zone.lower()]
    return [
        SelectChoice(zone, zone) for zone in rank_matches(zones, query, key=str.lower)
    ]


def suggest_locales(query, form):
    """Suggest the locales whose tag or name holds the query.

    The tags that start with the query come first, so fr comes before af.
    """
    query = query.lower()
    labels = locale_labels(str(get_locale()))
    tags = [tag for tag, label in labels.items() if query in label.lower()]
    return [
        SelectChoice(tag, labels[tag])
        for tag in rank_matches(tags, query, key=str.lower)
    ]


def known_or_stored(values):
    """Accept the known values and the claim stored on the persona."""

    def check(form, field):
        if field.errors or not field.data or field.data in values():
            return

        stored = form.persona.claims.get(field.short_name) if form.persona else None
        if field.data != stored:
            raise ValidationError(field.gettext("Not a valid choice."))

    return check


def check_birthdate(form, field):
    if not field.data:
        return

    if not BIRTHDATE_PATTERN.fullmatch(field.data):
        raise ValidationError(_("Use YYYY-MM-DD, YYYY or 0000-MM-DD."))

    if len(field.data) == 4:
        return

    # 0000 is the year of a birthdate without year. 2000 accepts 29 February.
    year = "2000" if field.data.startswith("0000") else field.data[:4]
    try:
        datetime.date.fromisoformat(year + field.data[4:])
    except ValueError:
        raise ValidationError(_("This date does not exist.")) from None


class PersonaForm(BaseForm):
    sub = StringField(
        _("Subject"),
        description=_("Leave empty to generate one."),
        filters=[lambda value: value.strip() if value else value],
        render_kw={"param": "sub"},
    )
    name = StringField(_("Full name"), render_kw={"param": "name"})
    preferred_username = StringField(
        _("Username"), render_kw={"param": "preferred_username"}
    )
    given_name = StringField(_("Given name"), render_kw={"param": "given_name"})
    family_name = StringField(_("Family name"), render_kw={"param": "family_name"})
    middle_name = StringField(_("Middle name"), render_kw={"param": "middle_name"})
    nickname = StringField(_("Nickname"), render_kw={"param": "nickname"})
    gender = StringField(_("Gender"), render_kw={"param": "gender"})
    birthdate = StringField(
        _("Birth date"),
        validators=[check_birthdate],
        description=_("YYYY-MM-DD, YYYY or 0000-MM-DD."),
        render_kw={"param": "birthdate"},
    )
    profile = URLField(
        _("Profile page"), validators=[check_url], render_kw={"param": "profile"}
    )
    website = URLField(
        _("Website"), validators=[check_url], render_kw={"param": "website"}
    )
    picture = URLField(
        _("Picture"),
        validators=[check_url],
        description=_("Leave empty to use the generated avatar."),
        render_kw={"param": "picture"},
    )
    email = StringField(_("Email"), render_kw={"param": "email"})
    email_verified = BooleanField(
        _("Email verified"), render_kw={"param": "email_verified"}
    ).triggered_by("email", on="input delay:300ms")
    phone_number = StringField(_("Phone number"), render_kw={"param": "phone_number"})
    phone_number_verified = BooleanField(
        _("Phone number verified"), render_kw={"param": "phone_number_verified"}
    ).triggered_by("phone_number", on="input delay:300ms")
    zoneinfo = ComboboxSingleField(
        _("Time zone"),
        suggest=suggest_time_zones,
        validators=[refuse_pending_query, known_or_stored(time_zones)],
        max_suggestions=50,
        search_label=_("Search"),
        remove_label=remove_label,
        render_kw={"param": "zoneinfo"},
    )
    locale = ComboboxSingleField(
        _("Locale"),
        suggest=suggest_locales,
        label_for=locale_label,
        validators=[refuse_pending_query, known_or_stored(locales)],
        max_suggestions=50,
        search_label=_("Search"),
        remove_label=remove_label,
        render_kw={"param": "locale"},
    )
    address_formatted = TextAreaField(
        _("Formatted address"), render_kw={"param": "formatted", "rows": 3}
    )
    address_street_address = TextAreaField(
        _("Street address"), render_kw={"param": "street_address", "rows": 2}
    )
    address_locality = StringField(_("Locality"), render_kw={"param": "locality"})
    address_region = StringField(_("Region"), render_kw={"param": "region"})
    address_postal_code = StringField(
        _("Postal code"), render_kw={"param": "postal_code"}
    )
    address_country = StringField(_("Country"), render_kw={"param": "country"})
    extra_claims = TextAreaField(
        _("Other claims"),
        description=_("A JSON object. Standard claims have their own field."),
        render_kw={"rows": 4},
    )
    save = SubmitField(_("Save"))

    # The birthdate field has its own validation.
    TEXT_CLAIMS = tuple(claim for claim in STRING_CLAIMS if claim != "birthdate")

    def inactive_fields(self):
        inactive = set()
        if not self.email.data:
            inactive.add("email_verified")

        if not self.phone_number.data:
            inactive.add("phone_number_verified")

        return inactive

    def __init__(self, persona=None, **kwargs):
        if persona is not None and "data" not in kwargs:
            kwargs["data"] = self.persona_data(persona)

        super().__init__(**kwargs)
        self.persona = persona

    @staticmethod
    def persona_data(persona):
        claims = dict(persona.claims)
        data = {key: claims.pop(key, None) for key in STANDARD_CLAIMS}
        data["sub"] = persona.sub
        for key in ADDRESS_FIELDS:
            data[f"address_{key}"] = (data.get("address") or {}).get(key)

        data.pop("address")
        data["extra_claims"] = json.dumps(claims, indent=2) if claims else ""
        return data

    def validate_sub(self, field):
        if not field.data:
            return

        if not is_valid_sub(field.data):
            raise ValidationError(_("Use at most 255 printable ASCII characters."))

        existing = Persona.query.filter_by(sub=field.data).first()
        if existing is not None and existing is not self.persona:
            raise ValidationError(_("A persona already uses this subject."))

    def validate_preferred_username(self, field):
        existing = find_by_username(field.data) if field.data else None
        if existing is not None and existing is not self.persona:
            raise ValidationError(_("A persona already uses this username."))

    def validate_extra_claims(self, field):
        try:
            claims = json.loads(field.data.strip() or "{}")
        except json.JSONDecodeError as error:
            raise ValidationError(str(error)) from None

        if not isinstance(claims, dict):
            raise ValidationError(_("The claims must be a JSON object."))

        standard = sorted(set(claims) & set(STANDARD_CLAIMS))
        if standard:
            raise ValidationError(
                _(
                    "These standard claims have their own field: %(claims)s",
                    claims=", ".join(standard),
                )
            )

    def to_claims(self):
        """Return the claims of the form. Empty values are left out."""
        claims = json.loads(self.extra_claims.data.strip() or "{}")
        for name in self.TEXT_CLAIMS:
            if self[name].data:
                claims[name] = self[name].data

        if self.birthdate.data:
            claims["birthdate"] = self.birthdate.data

        if self.email.data:
            claims["email_verified"] = self.email_verified.data

        if self.phone_number.data:
            claims["phone_number_verified"] = self.phone_number_verified.data

        # Keep the address members that the form has no field for.
        stored = self.persona.claims.get("address", {}) if self.persona else {}
        address = {
            key: value for key, value in stored.items() if key not in ADDRESS_FIELDS
        }
        address.update(
            {
                key: self[f"address_{key}"].data
                for key in ADDRESS_FIELDS
                if self[f"address_{key}"].data
            }
        )
        if address:
            claims["address"] = address

        claims["updated_at"] = int(time.time())
        return claims

    def save_persona(self):
        """Create or update the persona, and return it."""
        persona = self.persona
        if persona is None:
            persona = Persona(picture_svg=render_avatar())
            db.session.add(persona)

        persona.sub = self.sub.data or str(uuid.uuid4())
        persona.claims = self.to_claims()
        db.session.commit()
        return persona


class RandomPersonaForm(FlaskForm):
    locale = SelectField(
        _("Locale"),
        choices=[SelectChoice(locale, locale) for locale in RANDOM_LOCALES],
    )
    create = SubmitField(_("Random persona"))


class ImportForm(BaseForm):
    file = FileField(_("Snapshot file"), validators=[FileRequired()])
    upload = SubmitField(_("Import"))


class ConfirmImportForm(FlaskForm):
    snapshot = HiddenField()
    confirm = SubmitField(_("Replace everything"))
