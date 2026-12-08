"""The Authlib authorization server, built from the configuration document."""

import hashlib
import time

from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.integrations.flask_oauth2 import ResourceProtector
from authlib.integrations.sqla_oauth2 import create_bearer_token_validator
from authlib.integrations.sqla_oauth2 import create_query_client_func
from authlib.integrations.sqla_oauth2 import create_revocation_endpoint
from authlib.oauth2.form_post import FormPost
from authlib.oauth2.multiple_response_types import MultipleResponseTypes
from authlib.oauth2.rfc6749 import InvalidClientError
from authlib.oauth2.rfc6749 import InvalidGrantError
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc7523 import JWTBearerClientAssertion
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oidc.core import ClaimsParameter
from authlib.oidc.core import OpenIDCode
from authlib.oidc.core import OpenIDHybridGrant
from authlib.oidc.core import OpenIDImplicitGrant
from authlib.oidc.core import OpenIDJWTAuthenticationRequest
from authlib.oidc.core import UserInfoEndpoint
from authlib.oidc.core.grants.util import is_openid_scope
from authlib.oidc.prompt_create import PromptValues
from authlib.oidc.rpinitiated import EndSessionEndpoint
from flask import current_app
from flask import g
from flask import session
from flask import url_for
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.errors import UnsupportedAlgorithmError
from sqlalchemy.exc import IntegrityError

from .client_keys import ClientKeysError
from .client_keys import public_keys
from .client_keys import secret_key
from .interaction import SESSION_SID
from .interaction import end_browser_session
from .interaction import remember_logout_client
from .keys import active_key_set
from .keys import active_kid
from .keys import private_key_set
from .keys import public_jwks
from .metadata import issuer_for
from .models import AuthorizationCode
from .models import Client
from .models import ClientAssertion
from .models import Token
from .models import db
from .outbound import OutboundError
from .outbound import fetch
from .outbound import is_fetchable_url
from .personas import find_by_username
from .personas import user_info
from .registration import ConfigurationEndpoint
from .registration import RegistrationEndpoint
from .settings import HMAC_ALGORITHMS
from .settings import JWT_AUTH_METHODS
from .settings import USERINFO_ALGORITHMS
from .settings import is_backchannel_logout_enabled
from .settings import is_end_session_enabled
from .settings import is_oidc_enabled
from .snapshot import MAX_TIMESTAMP
from .store import settings_row
from .subjects import ClientPersona

CACHE_KEY = "auth_server_playground.server"


def code_nonce_exists(nonce, request):
    """Tell whether a stored code of the client has this nonce."""
    return (
        AuthorizationCode.query.filter_by(
            client_id=request.payload.client_id, nonce=nonce
        ).first()
        is not None
    )


class StoredCodeMixin:
    """Store the authorization codes of the code and hybrid flows."""

    def save_authorization_code(self, code, request):
        auth_code = AuthorizationCode(
            code=code,
            client_id=request.client.client_id,
            redirect_uri=request.payload.redirect_uri,
            scope=request.scope,
            persona_id=request.user.id,
            nonce=request.payload.data.get("nonce"),
            # Only the OpenID Connect grants and extension set them.
            auth_time=getattr(request, "auth_time", None),
            acr=getattr(request, "acr", None),
            # Only the ClaimsParameter extension sets it.
            claims_request=getattr(request, "claims_request", None),
            code_challenge=request.payload.data.get("code_challenge"),
            code_challenge_method=request.payload.data.get("code_challenge_method"),
            # Authlib has no hook for the sid of the ID tokens (Back-Channel
            # §2.1). The token endpoint reads it from the code.
            sid=session.get(SESSION_SID),
        )
        if is_openid_scope(request.scope):
            remember_logout_client(request.client)

        db.session.add(auth_code)
        db.session.commit()
        # In the hybrid flow, the tokens of the authorization endpoint come from
        # this code too: code_of and claims_request_of read it.
        request.authorization_code = auth_code
        return auth_code


class IDTokenHooks:
    """The ID token hooks of the code, implicit and hybrid flows.

    The class or the instance sets issuer and DEFAULT_EXPIRES_IN.
    """

    issuer = None

    def get_client_claims(self, client):
        return {"iss": issuer_for(self.issuer)}

    def resolve_client_private_key(self, client):
        return private_key_set()

    def get_encode_header(self, client):
        # Authlib has no separate hook for the keys that verify id_token_hint.
        # So resolve_client_private_key returns the retired keys too, and joserfc
        # would sign with a random key of the algorithm. The kid picks the active key.
        alg = self.get_client_algorithm(client)
        header = {"alg": alg}
        if kid := active_kid(alg):
            header["kid"] = kid

        return header

    def generate_user_info(self, user, scope, claims):
        return user_info(user.persona, scope, claims, user.client)


class BrowserSessionClaims:
    """Add the browser session to the ID tokens of the authorization endpoint.

    Authlib has no hook for the sid of the ID tokens. get_client_claims runs
    when the grant builds an ID token, in the browser request. It also adds
    the client to the clients to notify: the implicit flow stores no code.
    """

    sid_supported = False

    def get_client_claims(self, client):
        claims = super().get_client_claims(client)
        remember_logout_client(client)
        if self.sid_supported and (sid := session.get(SESSION_SID)):
            claims["sid"] = sid

        return claims


class AuthorizationCodeGrant(StoredCodeMixin, grants.AuthorizationCodeGrant):
    def query_authorization_code(self, code, client):
        auth_code = AuthorizationCode.query.filter_by(
            code=code, client_id=client.client_id
        ).first()
        if auth_code and not auth_code.is_expired():
            return auth_code

    def delete_authorization_code(self, authorization_code):
        db.session.delete(authorization_code)
        db.session.commit()

    def authenticate_user(self, authorization_code):
        return ClientPersona(authorization_code.persona, self.request.client)

    def revoke_authorization_code_tokens(self, code, client):
        """Revoke every token based on the code (RFC 6749 §4.1.2)."""
        now = int(time.time())
        Token.query.filter_by(authorization_code=code).update(
            {"access_token_revoked_at": now, "refresh_token_revoked_at": now}
        )
        db.session.commit()


class PlaygroundOpenIDImplicitGrant(
    BrowserSessionClaims, IDTokenHooks, OpenIDImplicitGrant
):
    def exists_nonce(self, nonce, request):
        """Accept every nonce. The server stores nothing in the implicit flow.

        Per OIDC Core §15.5.2, the client checks the nonce.
        """
        return False


class PlaygroundOpenIDHybridGrant(
    BrowserSessionClaims, StoredCodeMixin, IDTokenHooks, OpenIDHybridGrant
):
    def exists_nonce(self, nonce, request):
        return code_nonce_exists(nonce, request)


class PlaygroundOpenIDCode(IDTokenHooks, OpenIDCode):
    def __init__(self, issuer, id_token_lifetime, sid_supported):
        super().__init__(require_nonce=False)
        self.issuer = issuer
        # Authlib computes iat and exp from one clock reading.
        self.DEFAULT_EXPIRES_IN = id_token_lifetime
        self.sid_supported = sid_supported

    def get_authorization_code_claims(self, authorization_code):
        # Authlib has no hook for the sid of the ID tokens.
        claims = super().get_authorization_code_claims(authorization_code)
        if self.sid_supported and authorization_code.sid:
            claims["sid"] = authorization_code.sid

        return claims

    def exists_nonce(self, nonce, request):
        return code_nonce_exists(nonce, request)


class PlaygroundEndSessionEndpoint(EndSessionEndpoint):
    """OpenID Connect RP-Initiated Logout 1.0."""

    def get_server_jwks(self):
        # The retired keys still verify the ID tokens they signed.
        return public_jwks()

    def end_session(self, end_session_request):
        g.logout_results = end_browser_session()

    def resolve_client_from_id_token_claims(self, id_token_claims):
        # Authlib resolves a string aud only, but its own ID tokens hold a
        # one-element list. Per OIDC Core §2, both mean the same. Authlib main
        # fixes it (9490bf5b): remove this override with the upgrade.
        aud = id_token_claims.get("aud")
        if isinstance(aud, list) and len(aud) == 1:
            id_token_claims = {**id_token_claims, "aud": aud[0]}

        return super().resolve_client_from_id_token_claims(id_token_claims)


class PlaygroundUserInfoEndpoint(UserInfoEndpoint):
    def __init__(self, issuer, resource_protector):
        super().__init__(resource_protector=resource_protector)
        self.issuer = issuer

    def generate_user_info(self, user, scope, claims):
        return user_info(user.persona, scope, claims, user.client)

    def get_token_user(self, token):
        if token.persona is None:
            return None

        return ClientPersona(token.persona, token.get_client())

    def get_token_claims_request(self, token):
        return token.claims_request

    def get_issuer(self):
        return issuer_for(self.issuer)

    def get_supported_algorithms(self):
        # The published list limits registration, not signing. ID tokens
        # behave the same way: Authlib signs with the client algorithm.
        return USERINFO_ALGORITHMS

    def resolve_private_key(self):
        # With a key set, joserfc picks the key of the algorithm and writes
        # its kid. With a single key, it writes no kid (joserfc#115).
        return active_key_set()


class PlaygroundJWTAuthenticationRequest(OpenIDJWTAuthenticationRequest):
    """Accept signed and unsigned request objects, by value or by reference."""

    def __init__(
        self,
        issuer,
        algorithms,
        require_signed,
        allow_private_addresses,
        support_request,
        support_request_uri,
        require_request_uri_registration,
    ):
        super().__init__(
            support_request=support_request, support_request_uri=support_request_uri
        )
        self.issuer = issuer
        self.algorithms = algorithms
        self.require_signed = require_signed
        self.allow_private_addresses = allow_private_addresses
        self.require_request_uri_registration = require_request_uri_registration

    def get_client_request_uris(self, client):
        return client.client_metadata.get("request_uris", [])

    def validate_request_uri(self, request_uri, client):
        # Per RFC 9101 §10.4, fetching a request_uri exposes the server to
        # SSRF. outbound.fetch applies the address rule. The URL must use https,
        # unless AUTHLIB_INSECURE_TRANSPORT is set.
        return is_fetchable_url(request_uri)

    def get_request_object(self, request_uri):
        try:
            body = fetch(
                request_uri, allow_private_addresses=self.allow_private_addresses
            )
            document = body.decode()
        except (OutboundError, UnicodeDecodeError):
            return None

        # Authlib fetches the object at each pass (Authlib #971). The
        # authorization view compares the digest of the consent page with
        # the digest of the answer.
        g.request_object_digest = hashlib.sha256(body).hexdigest()
        return document

    def resolve_client_public_key(self, client):
        # Authlib asks for the key before it reads the alg, even for alg none.
        # joserfc calls resolve with the token.
        # It does not call it for alg none, so an unsigned object fetches nothing.
        def resolve(token):
            if token.headers()["alg"] in HMAC_ALGORITHMS:
                return secret_key(client)

            return public_keys(
                client, allow_private_addresses=self.allow_private_addresses
            )

        return resolve

    def get_request_object_signing_algorithms(self, client):
        # Per OIDC Registration §2, a client algorithm applies to all its
        # request objects.
        alg = client.client_metadata.get("request_object_signing_alg")
        wanted = [alg] if alg else self.algorithms
        return [candidate for candidate in wanted if candidate in self.algorithms]

    def get_client_require_signed_request_object(self, client):
        return bool(client.client_metadata.get("require_signed_request_object"))

    def get_server_metadata(self):
        return {
            "issuer": issuer_for(self.issuer),
            "request_object_signing_alg_values_supported": self.algorithms,
            "require_signed_request_object": self.require_signed,
            "require_request_uri_registration": self.require_request_uri_registration,
        }


class PlaygroundPromptValues(PromptValues):
    """Refuse the prompt values that the configuration does not list."""

    def __init__(self, values):
        self.values = list(values)

    def get_server_metadata(self):
        return {"prompt_values_supported": self.values}


class PlaygroundResponseModes(MultipleResponseTypes):
    """Accept the response modes of the configuration document."""

    def __init__(self, response_modes_supported):
        super().__init__([FormPost()])
        self.response_modes_supported = response_modes_supported

    def get_server_metadata(self):
        return {"response_modes_supported": self.response_modes_supported}


class PasswordGrant(grants.ResourceOwnerPasswordCredentialsGrant):
    def authenticate_user(self, username, password):
        """Return the persona. The playground does not check passwords.

        Authlib answers invalid_request when no user is found. Per RFC 6749
        §5.2, invalid resource owner credentials give invalid_grant.
        """
        persona = find_by_username(username)
        if persona is None:
            raise InvalidGrantError("Invalid 'username' or 'password' in request.")

        return persona

    def generate_token(self, *args, include_refresh_token=True, **kwargs):
        """Issue a refresh token only to a client that may use the refresh_token grant.

        Authlib issues one to any client here. The code grant checks the client.
        """
        allowed = self.request.client.check_grant_type("refresh_token")
        return super().generate_token(
            *args, include_refresh_token=include_refresh_token and allowed, **kwargs
        )


class RefreshTokenGrant(grants.RefreshTokenGrant):
    def authenticate_refresh_token(self, refresh_token):
        token = Token.query.filter_by(refresh_token=refresh_token).first()
        if token and token.is_refresh_token_active():
            return token

    def authenticate_user(self, credential):
        return credential.persona

    def revoke_old_credential(self, credential):
        now = int(time.time())
        credential.access_token_revoked_at = now
        # Without rotation, no new refresh token is issued: the old one stays valid.
        if self.INCLUDE_NEW_REFRESH_TOKEN:
            credential.refresh_token_revoked_at = now

        db.session.commit()


class PlaygroundCodeChallenge(CodeChallenge):
    def __init__(self, methods, required_for):
        super().__init__()
        # Authlib reads the supported methods from an attribute, not from the
        # server metadata.
        self.SUPPORTED_CODE_CHALLENGE_METHOD = list(methods)
        self.required_for = required_for

    def __call__(self, grant):
        if hasattr(grant, "validate_token_request"):
            super().__call__(grant)
            return

        # Authlib hooks validate_token_request, which the hybrid grant lacks.
        # The token endpoint checks the code verifier through the code grant.
        grant.register_authorization_parameters(
            {"code_challenge": str, "code_challenge_method": str}
        )
        grant.register_hook(
            self.validate_code_challenge,
            after=grant.validate_authorization_request_payload,
        )

    def is_code_challenge_required(self, request):
        if self.required_for == "all":
            return True

        return super().is_code_challenge_required(request)


class PlaygroundClientAssertion(JWTBearerClientAssertion):
    """private_key_jwt or client_secret_jwt (RFC 7523 §2.2, OIDC Core §9)."""

    def __init__(self, method, algorithms, issuer, allow_private_addresses):
        super().__init__()
        self.CLIENT_AUTH_METHOD = method
        self.algorithms = [alg for alg in algorithms if alg in JWT_AUTH_METHODS[method]]
        self.issuer = issuer
        self.allow_private_addresses = allow_private_addresses

    def __call__(self, query_client, request):
        # The Authlib dispatcher stops at the first exception, and
        # JWTBearerClientAssertion raises one for a client of the other
        # method. So each instance leaves these clients to the other one,
        # before the jti is used.
        method = self.claimed_method(query_client, request)
        if method is not None and method != self.CLIENT_AUTH_METHOD:
            return None

        return super().__call__(query_client, request)

    def claimed_method(self, query_client, request):
        """Return the method of the client in the assertion, if it exists."""
        assertion = request.form.get("client_assertion")
        if (
            request.form.get("client_assertion_type") != self.CLIENT_ASSERTION_TYPE
            or not assertion
        ):
            return None

        try:
            _, claims = self.extract_assertion(assertion)
        except InvalidClientError:
            return None

        client_id = claims.get("sub")
        client = query_client(client_id) if isinstance(client_id, str) else None
        return client.token_endpoint_auth_method if client else None

    def get_audiences(self):
        return [issuer_for(self.issuer), url_for("oauth.issue_token", _external=True)]

    def resolve_client_public_key(self, client):
        # Authlib calls jwt.decode without algorithms, and joserfc then
        # accepts HS256, RS256 and ES256 only, whatever the server publishes.
        # So process_assertion_claims passes the algorithms itself. An empty
        # list must be refused here: joserfc would take it as "use the
        # defaults". It also avoids fetching the jwks_uri for nothing.
        if not self.algorithms:
            raise InvalidClientError(
                description=f"The server has no algorithm for {self.CLIENT_AUTH_METHOD}."
            )

        try:
            if self.CLIENT_AUTH_METHOD == "client_secret_jwt":
                key = secret_key(client)
            else:
                key = public_keys(
                    client, allow_private_addresses=self.allow_private_addresses
                )
        except ClientKeysError as error:
            raise InvalidClientError(description=error.description) from error

        required = client.client_metadata.get("token_endpoint_auth_signing_alg")

        # Authlib ignores token_endpoint_auth_signing_alg of the client.
        def resolve(token):
            if required and token.headers()["alg"] != required:
                raise UnsupportedAlgorithmError(f"The client signs with {required}.")

            return key

        return resolve

    def process_assertion_claims(self, assertion, resolve_key):
        try:
            token = jwt.decode(assertion, resolve_key, algorithms=self.algorithms)
        except JoseError as error:
            raise InvalidClientError(description=error.description) from error

        self.verify_claims(token.claims)
        return token.claims

    def validate_jti(self, claims, jti):
        # A huge exp would overflow the integer column.
        if not 0 <= claims["exp"] <= MAX_TIMESTAMP:
            raise InvalidClientError(description="Invalid claim: 'exp'")

        db.session.add(
            ClientAssertion(
                client_id=claims["sub"], jti=str(jti), expires_at=int(claims["exp"])
            )
        )
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return False

        return True


GRANTS = {
    "authorization_code": AuthorizationCodeGrant,
    "implicit": grants.ImplicitGrant,
    "password": PasswordGrant,
    "client_credentials": grants.ClientCredentialsGrant,
    "refresh_token": RefreshTokenGrant,
}


def code_of(request):
    """Return the authorization code that the new token comes from, if any."""
    if authorization_code := getattr(request, "authorization_code", None):
        return authorization_code.code

    # A refreshed token keeps the code of the token it replaces.
    if refresh_token := getattr(request, "refresh_token", None):
        return refresh_token.authorization_code

    return None


def claims_request_of(request):
    """Return the claims parameter of the request behind the new token, if any."""
    if authorization_code := getattr(request, "authorization_code", None):
        return authorization_code.claims_request

    # A refreshed token keeps the claims request of the token it replaces.
    if refresh_token := getattr(request, "refresh_token", None):
        return refresh_token.claims_request

    # A token from the authorization endpoint.
    return getattr(request, "claims_request", None)


def token_saver(refresh_token_lifetime):
    """Return a save_token function that sets the expiration of refresh tokens."""

    def save_token(token, request):
        now = int(time.time())
        item = Token(
            client_id=request.client.client_id,
            persona_id=request.user.id if request.user else None,
            authorization_code=code_of(request),
            claims_request=claims_request_of(request),
            **{**token, "issued_at": now},
        )
        if item.refresh_token:
            item.refresh_token_expires_at = now + refresh_token_lifetime

        db.session.add(item)
        db.session.commit()

    return save_token


def configured(cls, **attributes):
    """Return a subclass of cls with the given class attributes.

    Authlib grants and endpoints read their client authentication methods,
    their response types and their ID token settings from class attributes,
    not from the server metadata. Each build makes its own classes.
    """
    return type(cls.__name__, (cls,), attributes)


def build_server(document):
    """Build an authorization server that follows the configuration document."""
    metadata = document["metadata"]
    settings = document["settings"]
    grant_types = metadata["grant_types_supported"]
    auth_methods = metadata["token_endpoint_auth_methods_supported"]
    pkce_methods = metadata["code_challenge_methods_supported"]
    sid_supported = is_backchannel_logout_enabled(document)

    server = AuthorizationServer(
        query_client=create_query_client_func(db.session, Client),
        save_token=token_saver(settings["refresh_token_lifetime"]),
    )
    server.load_config(
        {
            "OAUTH2_SCOPES_SUPPORTED": metadata["scopes_supported"],
            "OAUTH2_REFRESH_TOKEN_GENERATOR": "refresh_token" in grant_types,
            "OAUTH2_TOKEN_EXPIRES_IN": {
                grant_type: settings["access_token_lifetime"]
                for grant_type in grant_types
            },
        }
    )

    listed = set(metadata["response_types_supported"])
    pkce = (
        PlaygroundCodeChallenge(pkce_methods, settings["pkce_required"])
        if pkce_methods
        else None
    )
    for grant_type in grant_types:
        attributes = {}
        if grant_type in ("authorization_code", "implicit"):
            # An empty set keeps the code grant for the token endpoint.
            # The hybrid flow needs it.
            attributes["RESPONSE_TYPES"] = GRANTS[grant_type].RESPONSE_TYPES & listed

        if grant_type != "implicit":
            attributes["TOKEN_ENDPOINT_AUTH_METHODS"] = [
                method
                for method in auth_methods
                # Only confidential clients use this grant (RFC 6749 §4.4).
                if grant_type != "client_credentials" or method != "none"
            ]

        if grant_type == "refresh_token":
            attributes["INCLUDE_NEW_REFRESH_TOKEN"] = settings["refresh_token_rotation"]

        extensions = []
        if grant_type == "authorization_code" and pkce:
            extensions.append(pkce)

        if grant_type == "authorization_code" and is_oidc_enabled(document):
            extensions.append(
                PlaygroundOpenIDCode(
                    metadata["issuer"], settings["id_token_lifetime"], sid_supported
                )
            )

        server.register_grant(configured(GRANTS[grant_type], **attributes), extensions)

    if is_oidc_enabled(document):
        for cls, extensions in (
            (PlaygroundOpenIDImplicitGrant, []),
            (PlaygroundOpenIDHybridGrant, [pkce] if pkce else []),
        ):
            server.register_grant(
                configured(
                    cls,
                    RESPONSE_TYPES=cls.RESPONSE_TYPES & listed,
                    issuer=metadata["issuer"],
                    DEFAULT_EXPIRES_IN=settings["id_token_lifetime"],
                    sid_supported=sid_supported,
                ),
                extensions,
            )

    # OAuth 2.0 Multiple Response Type Encoding Practices and Form Post
    # Response Mode apply to every flow of the authorization endpoint.
    server.register_extension(
        PlaygroundResponseModes(metadata["response_modes_supported"])
    )

    revocation_methods = metadata["revocation_endpoint_auth_methods_supported"]
    jwt_methods = set(auth_methods)
    if settings["revocation_enabled"]:
        jwt_methods |= set(revocation_methods)

    for method in JWT_AUTH_METHODS:
        if method not in jwt_methods:
            continue

        server.register_client_auth_method(
            method,
            PlaygroundClientAssertion(
                method,
                metadata["token_endpoint_auth_signing_alg_values_supported"],
                metadata["issuer"],
                settings["outbound_private_addresses"],
            ),
        )

    if settings["revocation_enabled"]:
        endpoint = create_revocation_endpoint(db.session, Token)
        server.register_endpoint(
            configured(endpoint, CLIENT_AUTH_METHODS=list(revocation_methods))
        )

    if is_oidc_enabled(document):
        server.register_endpoint(
            PlaygroundUserInfoEndpoint(
                metadata["issuer"],
                resource_protector=require_oauth,
            )
        )
        if is_end_session_enabled(document):
            server.register_endpoint(PlaygroundEndSessionEndpoint)

        if metadata["claims_parameter_supported"]:
            server.register_extension(ClaimsParameter())

        server.register_extension(
            PlaygroundPromptValues(metadata["prompt_values_supported"])
        )
        server.register_extension(
            PlaygroundJWTAuthenticationRequest(
                metadata["issuer"],
                metadata["request_object_signing_alg_values_supported"],
                metadata["require_signed_request_object"],
                settings["outbound_private_addresses"],
                metadata["request_parameter_supported"],
                metadata["request_uri_parameter_supported"],
                metadata["require_request_uri_registration"],
            )
        )

    registration = settings["registration"]
    if registration != "disabled":
        oidc = is_oidc_enabled(document)
        server.register_endpoint(
            RegistrationEndpoint(
                registration,
                settings["initial_access_token"],
                oidc,
                settings["outbound_private_addresses"],
            )
        )
        server.register_endpoint(
            ConfigurationEndpoint(oidc, settings["outbound_private_addresses"])
        )

    return server


def get_server():
    """Return the server of the current configuration.

    The server is rebuilt when the revision of the settings changes. Two
    threads may rebuild it at the same time. They build the same server, so
    the last one wins.
    """
    row = settings_row()
    cached = current_app.extensions.get(CACHE_KEY)
    if cached is None or cached[0] != row.revision:
        cached = (row.revision, build_server(row.document))
        current_app.extensions[CACHE_KEY] = cached

    return cached[1]


require_oauth = ResourceProtector()
require_oauth.register_token_validator(
    create_bearer_token_validator(db.session, Token)()
)
