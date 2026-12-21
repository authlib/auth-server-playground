"""The Authlib authorization server, built from the configuration document."""

import hashlib
import time
from collections.abc import Callable
from typing import Any
from typing import TypeVar
from typing import cast

from authlib.common.security import generate_token
from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.integrations.flask_oauth2 import ResourceProtector
from authlib.integrations.sqla_oauth2 import SQLAlchemyBearerTokenValidator
from authlib.integrations.sqla_oauth2 import SQLAlchemyRevocationEndpoint
from authlib.integrations.sqla_oauth2 import create_query_client_func
from authlib.oauth2.form_post import FormPost
from authlib.oauth2.multiple_response_types import MultipleResponseTypes
from authlib.oauth2.rfc6749 import InvalidClientError
from authlib.oauth2.rfc6749 import InvalidGrantError
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc6749.grants.base import AuthorizationEndpointMixin
from authlib.oauth2.rfc6749.grants.base import BaseGrant
from authlib.oauth2.rfc6750 import FormEncodedBodyToken
from authlib.oauth2.rfc7523 import JWTBearerClientAssertion
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oauth2.rfc9207 import IssuerParameter
from authlib.oidc.backchannel import SessionIDClaimMixin
from authlib.oidc.core import ClaimsParameter
from authlib.oidc.core import ClientSecretJWTAuthentication
from authlib.oidc.core import OpenIDCode
from authlib.oidc.core import OpenIDHybridGrant
from authlib.oidc.core import OpenIDImplicitGrant
from authlib.oidc.core import OpenIDJWTAuthenticationRequest
from authlib.oidc.core import PrivateKeyJWTAuthentication
from authlib.oidc.core import UserInfo
from authlib.oidc.core import UserInfoEndpoint
from authlib.oidc.core.grants._legacy import LegacyMixin
from authlib.oidc.core.grants.util import is_openid_scope
from authlib.oidc.prompt_create import PromptValues
from authlib.oidc.registration import TokenEndpointAuthSigningAlg
from authlib.oidc.rpinitiated import EndSessionEndpoint
from authlib.oidc.rpinitiated import EndSessionRequest
from flask import current_app
from flask import g
from flask import session
from flask import url_for
from joserfc.jwk import Key
from joserfc.jwk import KeySet
from sqlalchemy import delete
from sqlalchemy import select
from sqlalchemy import update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.exc import InvalidRequestError

from .client_keys import ClientKeysError
from .client_keys import public_keys
from .interaction import SESSION_SID
from .interaction import end_browser_session
from .interaction import remember_logout_client
from .keys import private_key_set
from .keys import signing_key
from .metadata import issuer_for
from .models import AuthorizationCode
from .models import Client
from .models import ClientAssertion
from .models import Persona
from .models import Token
from .models import db
from .outbound import OutboundError
from .outbound import fetch
from .outbound import is_fetchable_url
from .personas import find_by_username
from .personas import user_info
from .registration import ConfigurationEndpoint
from .registration import RegistrationEndpoint
from .settings import USERINFO_ALGORITHMS
from .settings import Document
from .settings import is_backchannel_logout_enabled
from .settings import is_end_session_enabled
from .settings import is_oidc_enabled
from .snapshot import MAX_TIMESTAMP
from .store import settings_row
from .subjects import client_sub

CACHE_KEY = "auth_server_playground.server"

T = TypeVar("T")

# Authlib's code mixin expires a code 5 minutes after it is issued.
CODE_LIFETIME = 300


def code_nonce_exists(nonce: str, request: OAuth2Request[Client, Persona]) -> bool:
    """Tell whether an unexpired code of the client has this nonce."""
    return (
        db.session.scalar(
            select(AuthorizationCode)
            .filter_by(client_id=request.payload.client_id, nonce=nonce)
            .where(AuthorizationCode.issued_at >= int(time.time()) - CODE_LIFETIME)
        )
        is not None
    )


class StoredCodeMixin:
    """Store the authorization codes of the code and hybrid flows."""

    def save_authorization_code(
        self, code: str, request: OAuth2Request[Client, Persona]
    ) -> AuthorizationCode:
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
            # SessionIDClaimMixin reads it from the code at the token endpoint.
            sid=session.get(SESSION_SID),
            grant_id=generate_token(48),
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

    issuer: str | None = None

    def get_client_claims(self, client: Client) -> dict[str, Any]:
        return {"iss": issuer_for(self.issuer)}

    def generate_user_info(
        self, user: Persona, scope: str, claims: dict[str, Any] | None
    ) -> UserInfo:
        return user_info(user, self.id_token_scope(scope), claims)

    def id_token_scope(self, scope: str) -> str:
        """Return the scope whose claims go in the ID token.

        Per OIDC Core §5.4, the scope claims are in the UserInfo response when
        an access token is issued. The code and hybrid flows always issue one.
        """
        return "openid"

    def get_client_sub(self, client: Client, sub: str) -> str:
        return client_sub(client, sub)


class LogoutClientClaims(LegacyMixin[Client]):
    """Add the client to the clients to notify at logout.

    get_client_claims runs when the grant builds an ID token, in the browser
    request. The implicit flow stores no code, so it is the place to do it.
    """

    def get_client_claims(self, client: Client) -> dict[str, Any]:
        remember_logout_client(client)
        return super().get_client_claims(client)


class AuthorizationCodeGrant(
    StoredCodeMixin,
    grants.AuthorizationCodeGrant[Client, Persona, AuthorizationCode],
):
    def query_authorization_code(
        self, code: str, client: Client
    ) -> AuthorizationCode | None:
        auth_code = db.session.scalar(
            select(AuthorizationCode).filter_by(code=code, client_id=client.client_id)
        )
        if auth_code is None or auth_code.is_expired():
            return None

        return auth_code

    def delete_authorization_code(self, authorization_code: AuthorizationCode) -> None:
        """Delete the code, or refuse it if another request used it first."""
        # The OpenID Connect hooks read the code after this method. It stays
        # loaded and leaves the session, so the deletion does not expire it.
        try:
            db.session.refresh(authorization_code)
        except InvalidRequestError as error:
            raise InvalidGrantError() from error

        db.session.expunge(authorization_code)
        result = db.session.execute(
            delete(AuthorizationCode).filter_by(id=authorization_code.id)
        )
        # SQLAlchemy types the result of a DELETE as a plain Result.
        deleted = cast(CursorResult[Any], result).rowcount
        db.session.commit()
        if not deleted:
            raise InvalidGrantError()

    def authenticate_user(self, authorization_code: AuthorizationCode) -> Persona:
        return authorization_code.persona

    def revoke_authorization_code_tokens(self, code: str, client: Client) -> None:
        """Revoke every token based on the code (RFC 6749 §4.1.2)."""
        revoke_tokens(authorization_code=code, client_id=client.client_id)


class PlaygroundOpenIDImplicitGrant(
    LogoutClientClaims, IDTokenHooks, OpenIDImplicitGrant[Client, Persona]
):
    def exists_nonce(self, nonce: str, request: OAuth2Request[Client, Persona]) -> bool:
        """Accept every nonce. The server stores nothing in the implicit flow.

        Per OIDC Core §15.5.2, the client checks the nonce.
        """
        return False

    def id_token_scope(self, scope: str) -> str:
        """Give the scope claims to the ID token of response_type=id_token.

        Per OIDC Core §5.4, no access token is issued, so UserInfo cannot give them.
        """
        if self.request.payload.response_type == "id_token":
            return scope

        return super().id_token_scope(scope)


class PlaygroundOpenIDHybridGrant(
    LogoutClientClaims,
    StoredCodeMixin,
    IDTokenHooks,
    OpenIDHybridGrant[Client, Persona],
):
    def exists_nonce(self, nonce: str, request: OAuth2Request[Client, Persona]) -> bool:
        return code_nonce_exists(nonce, request)


class PlaygroundOpenIDCode(
    IDTokenHooks, OpenIDCode[Client, Persona, AuthorizationCode]
):
    def __init__(self, issuer: str | None, id_token_lifetime: int) -> None:
        super().__init__(require_nonce=False)
        self.issuer = issuer
        # Authlib computes iat and exp from one clock reading.
        self.DEFAULT_EXPIRES_IN = id_token_lifetime

    def exists_nonce(self, nonce: str, request: OAuth2Request[Client, Persona]) -> bool:
        return code_nonce_exists(nonce, request)


class PlaygroundIssuerParameter(IssuerParameter):
    """Add the issuer to the authorization responses (RFC 9207)."""

    def __init__(self, issuer: str | None) -> None:
        self.issuer = issuer

    def get_issuer(self) -> str:
        return issuer_for(self.issuer)


class PlaygroundEndSessionEndpoint(EndSessionEndpoint[Client, Persona]):
    """OpenID Connect RP-Initiated Logout 1.0."""

    def end_session(
        self, end_session_request: EndSessionRequest[Client, Persona]
    ) -> None:
        g.logout_results = end_browser_session()

    def is_post_logout_redirect_uri_legitimate(
        self,
        request: OAuth2Request[Client, Persona],
        post_logout_redirect_uri: str,
        client: Client,
        logout_hint: str | None,
    ) -> bool:
        # Per RP-Initiated §3, a redirection without id_token_hint needs other
        # means to trust the URI. Here, the user confirmed the logout. Authlib
        # already checked that the URI is registered for the client.
        return g.get("logout_confirmed", False)


class PlaygroundUserInfoEndpoint(UserInfoEndpoint[Client, Persona]):
    def __init__(
        self, issuer: str | None, resource_protector: ResourceProtector
    ) -> None:
        super().__init__(resource_protector=resource_protector)
        self.issuer = issuer

    def generate_user_info(
        self, user: Persona, scope: str, claims: dict[str, Any] | None
    ) -> UserInfo:
        return user_info(user, scope, claims)

    def get_client_sub(self, client: Client, sub: str) -> str:
        return client_sub(client, sub)

    def get_token_user(self, token: Token) -> Persona | None:
        return token.persona

    def get_token_claims_request(self, token: Token) -> dict[str, Any] | None:
        return token.claims_request

    def get_issuer(self) -> str:
        return issuer_for(self.issuer)

    def get_supported_algorithms(self) -> list[str]:
        # The published list limits registration, not signing. ID tokens
        # behave the same way: Authlib signs with the client algorithm.
        return USERINFO_ALGORITHMS


class PlaygroundJWTAuthenticationRequest(OpenIDJWTAuthenticationRequest[Client]):
    """Accept signed and unsigned request objects, by value or by reference."""

    def __init__(
        self,
        issuer: str | None,
        algorithms: list[str],
        require_signed: bool,
        allow_private_addresses: bool,
        support_request: bool,
        support_request_uri: bool,
        require_request_uri_registration: bool,
    ) -> None:
        super().__init__(
            support_request=support_request, support_request_uri=support_request_uri
        )
        self.issuer = issuer
        self.algorithms = algorithms
        self.require_signed = require_signed
        self.allow_private_addresses = allow_private_addresses
        self.require_request_uri_registration = require_request_uri_registration

    def get_client_request_uris(self, client: Client) -> list[str]:
        return client.client_metadata.get("request_uris", [])

    def validate_request_uri(self, request_uri: str, client: Client) -> bool:
        # Per RFC 9101 §10.4, fetching a request_uri exposes the server to
        # SSRF. outbound.fetch applies the address rule. The URL must use https,
        # unless AUTHLIB_INSECURE_TRANSPORT is set.
        return is_fetchable_url(request_uri)

    def get_request_object(self, request_uri: str) -> str | None:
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

    def resolve_client_jwks(self, client: Client) -> KeySet:
        # Authlib asks for it only for a signed object, so an unsigned object
        # fetches nothing.
        return public_keys(client, allow_private_addresses=self.allow_private_addresses)

    def get_request_object_signing_algorithms(self, client: Client) -> list[str]:
        # Authlib keeps the request_object_signing_alg of the client among them.
        return self.algorithms

    def get_client_require_signed_request_object(self, client: Client) -> bool:
        return bool(client.client_metadata.get("require_signed_request_object"))

    def get_server_metadata(self) -> dict[str, Any]:
        return {
            "issuer": issuer_for(self.issuer),
            "request_object_signing_alg_values_supported": self.algorithms,
            "require_signed_request_object": self.require_signed,
            "require_request_uri_registration": self.require_request_uri_registration,
        }


class PlaygroundPromptValues(PromptValues):
    """Refuse the prompt values that the configuration does not list."""

    def __init__(self, values: list[str]) -> None:
        self.values = list(values)

    def get_server_metadata(self) -> dict[str, Any]:
        return {"prompt_values_supported": self.values}


class PlaygroundResponseModes(MultipleResponseTypes):
    """Accept the response modes of the configuration document."""

    def __init__(self, response_modes_supported: list[str]) -> None:
        super().__init__([FormPost()])
        self.response_modes_supported = response_modes_supported

    def get_server_metadata(self) -> dict[str, Any]:
        return {"response_modes_supported": self.response_modes_supported}


class PasswordGrant(grants.ResourceOwnerPasswordCredentialsGrant[Client, Persona]):
    def authenticate_user(self, username: str, password: str) -> Persona | None:
        """Return the persona. The playground does not check passwords."""
        return find_by_username(username)


class RefreshTokenGrant(grants.RefreshTokenGrant[Client, Persona, Token]):
    def authenticate_refresh_token(self, refresh_token: str) -> Token | None:
        token = db.session.scalar(select(Token).filter_by(refresh_token=refresh_token))
        if token is None or not token.is_refresh_token_active():
            return None

        return token

    def authenticate_user(self, refresh_token: Token) -> Persona | None:
        return refresh_token.persona

    def revoke_old_credential(self, refresh_token: Token) -> None:
        now = int(time.time())
        # Without rotation, no new refresh token is issued: the old one stays valid.
        if not self.INCLUDE_NEW_REFRESH_TOKEN:
            refresh_token.access_token_revoked_at = now
            db.session.commit()
            return

        # Two requests may use the refresh token at the same time. Only the
        # first one revokes it.
        result = db.session.execute(
            update(Token)
            .filter_by(id=refresh_token.id, refresh_token_revoked_at=0)
            .values(access_token_revoked_at=now, refresh_token_revoked_at=now)
        )
        # SQLAlchemy types the result of an UPDATE as a plain Result.
        revoked = cast(CursorResult[Any], result).rowcount
        db.session.commit()
        if not revoked:
            raise InvalidGrantError()

    def revoke_refresh_token_tokens(self, refresh_token: str, client: Client) -> None:
        """Revoke the tokens of the grant when a revoked refresh token is used.

        Per RFC 9700 §4.14.2, the server cannot tell the attacker from the
        client. An unknown or expired refresh token revokes nothing.
        """
        token = db.session.scalar(
            select(Token).filter_by(
                refresh_token=refresh_token, client_id=client.client_id
            )
        )
        if token is None or not token.refresh_token_revoked_at or not token.grant_id:
            return

        revoke_tokens(grant_id=token.grant_id)


class PlaygroundCodeChallenge(CodeChallenge):
    def __init__(self, methods: list[str], required_for: str) -> None:
        super().__init__()
        # Authlib reads the supported methods from an attribute, not from the
        # server metadata.
        self.SUPPORTED_CODE_CHALLENGE_METHOD = list(methods)
        self.required_for = required_for

    def is_code_challenge_required(self, request: OAuth2Request[Any, Any]) -> bool:
        if self.required_for == "all":
            return True

        return super().is_code_challenge_required(request)


class AssertionHooks(JWTBearerClientAssertion[Client]):
    """The hooks of private_key_jwt and client_secret_jwt (RFC 7523 §2.2, OIDC Core §9)."""

    def __init__(
        self, algorithms: list[str], issuer: str | None, allow_private_addresses: bool
    ) -> None:
        super().__init__()
        # The server may disable some algorithms of the method.
        self.ALGORITHMS = [
            alg for alg in algorithms if alg in (type(self).ALGORITHMS or [])
        ]
        self.issuer = issuer
        self.allow_private_addresses = allow_private_addresses

    def check_algorithms(self) -> None:
        """Refuse the assertions when the server has no algorithm for the method.

        joserfc would read an empty list as its default algorithms. It also
        avoids fetching the jwks_uri for nothing.
        """
        if not self.ALGORITHMS:
            raise InvalidClientError(
                description=f"The server has no algorithm for {self.CLIENT_AUTH_METHOD}."
            )

    def get_audiences(self) -> list[str]:
        return [issuer_for(self.issuer), url_for("oauth.issue_token", _external=True)]

    def validate_jti(self, claims: dict[str, Any], jti: str) -> bool:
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


class PlaygroundClientSecretJWT(AssertionHooks, ClientSecretJWTAuthentication[Client]):
    def resolve_client_secret(self, client: Client) -> str | None:
        self.check_algorithms()
        return client.client_secret


class PlaygroundPrivateKeyJWT(AssertionHooks, PrivateKeyJWTAuthentication[Client]):
    def resolve_client_jwks(self, client: Client) -> KeySet:
        self.check_algorithms()
        try:
            return public_keys(
                client, allow_private_addresses=self.allow_private_addresses
            )
        except ClientKeysError as error:
            raise InvalidClientError(description=error.description) from error


ASSERTION_METHODS = {
    "client_secret_jwt": PlaygroundClientSecretJWT,
    "private_key_jwt": PlaygroundPrivateKeyJWT,
}


#: The grants of the authorization endpoint.
AUTHORIZATION_GRANTS: dict[str, type[AuthorizationEndpointMixin[Client, Persona]]] = {
    "authorization_code": AuthorizationCodeGrant,
    "implicit": grants.ImplicitGrant,
}
GRANTS: dict[str, type[BaseGrant[Client, Persona]]] = {
    "authorization_code": AuthorizationCodeGrant,
    "implicit": grants.ImplicitGrant,
    "password": PasswordGrant,
    "client_credentials": grants.ClientCredentialsGrant,
    "refresh_token": RefreshTokenGrant,
}


class RevocationEndpoint(SQLAlchemyRevocationEndpoint[Client, Persona, Token]):
    session = db.session
    token_model = Token

    def revoke_token(
        self, token: Token, request: OAuth2Request[Client, Persona]
    ) -> None:
        """Revoke the token. A refresh token also revokes the tokens of its grant.

        Per RFC 7009 §2.1, the access tokens of the same grant should be
        revoked with the refresh token.
        """
        super().revoke_token(token, request)
        if request.refresh_token is None or not token.grant_id:
            return

        revoke_tokens(grant_id=token.grant_id)


def revoke_tokens(**criteria: str) -> None:
    """Revoke the access and refresh tokens that match the criteria."""
    now = int(time.time())
    db.session.execute(
        update(Token)
        .filter_by(**criteria)
        .values(access_token_revoked_at=now, refresh_token_revoked_at=now)
    )
    db.session.commit()


def grant_of(request: OAuth2Request[Client, Persona]) -> str:
    """Return the grant id of the new token.

    It is the one of the refreshed token or of the code, or a new one.
    """
    refresh_token = getattr(request, "refresh_token", None)
    if refresh_token and refresh_token.grant_id:
        return refresh_token.grant_id

    if authorization_code := getattr(request, "authorization_code", None):
        return authorization_code.grant_id

    return generate_token(48)


def code_of(request: OAuth2Request[Client, Persona]) -> str | None:
    """Return the authorization code that the new token comes from, if any."""
    if authorization_code := getattr(request, "authorization_code", None):
        return authorization_code.code

    # A refreshed token keeps the code of the token it replaces.
    if refresh_token := getattr(request, "refresh_token", None):
        return refresh_token.authorization_code

    return None


def claims_request_of(request: OAuth2Request[Client, Persona]) -> dict[str, Any] | None:
    """Return the claims parameter of the request behind the new token, if any."""
    if authorization_code := getattr(request, "authorization_code", None):
        return authorization_code.claims_request

    # A refreshed token keeps the claims request of the token it replaces.
    if refresh_token := getattr(request, "refresh_token", None):
        return refresh_token.claims_request

    # A token from the authorization endpoint.
    return getattr(request, "claims_request", None)


def token_saver(
    refresh_token_lifetime: int,
) -> Callable[[dict[str, Any], OAuth2Request[Client, Persona]], None]:
    """Return a save_token function that sets the expiration of refresh tokens."""

    def save_token(
        token: dict[str, Any], request: OAuth2Request[Client, Persona]
    ) -> None:
        now = int(time.time())
        item = Token(
            client_id=request.client.client_id,
            persona_id=request.user.id if request.user else None,
            authorization_code=code_of(request),
            grant_id=grant_of(request),
            claims_request=claims_request_of(request),
            **{**token, "issued_at": now},
        )
        if item.refresh_token:
            item.refresh_token_expires_at = now + refresh_token_lifetime

        db.session.add(item)
        db.session.commit()

    return save_token


def configured(cls: type[T], **attributes: Any) -> type[T]:
    """Return a subclass of cls with the given class attributes.

    Authlib grants and endpoints read their client authentication methods,
    their response types and their ID token settings from class attributes,
    not from the server metadata. Each build makes its own classes.
    """
    return cast(type[T], type(cls.__name__, (cls,), attributes))


def with_sid(cls: type[T], sid_supported: bool) -> type[T]:
    """Return cls, with the sid in its ID tokens when the server publishes it.

    Per Back-Channel §2.1, the sid goes in the ID tokens when
    backchannel_logout_session_supported is true.
    """
    if not sid_supported:
        return cls

    return cast(type[T], type(cls.__name__, (SessionIDClaimMixin, cls), {}))


class PlaygroundAuthorizationServer(AuthorizationServer[Client, Persona]):
    """Sign with the active keys. The retired keys still verify the ID tokens they signed."""

    def resolve_jwks(self) -> KeySet:
        return private_key_set()

    def resolve_signing_key(self, alg: str) -> Key:
        return signing_key(alg)


def build_server(document: Document) -> PlaygroundAuthorizationServer:
    """Build an authorization server that follows the configuration document."""
    metadata = document["metadata"]
    settings = document["settings"]
    grant_types = metadata["grant_types_supported"]
    auth_methods = metadata["token_endpoint_auth_methods_supported"]
    pkce_methods = metadata["code_challenge_methods_supported"]
    sid_supported = is_backchannel_logout_enabled(document)

    server = PlaygroundAuthorizationServer(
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
        attributes: dict[str, Any] = {}
        if grant_cls := AUTHORIZATION_GRANTS.get(grant_type):
            # An empty set keeps the code grant for the token endpoint.
            # The hybrid flow needs it.
            attributes["RESPONSE_TYPES"] = grant_cls.RESPONSE_TYPES & listed

        if grant_type != "implicit":
            attributes["TOKEN_ENDPOINT_AUTH_METHODS"] = [
                method
                for method in auth_methods
                # Only confidential clients use this grant (RFC 6749 §4.4).
                if grant_type != "client_credentials" or method != "none"
            ]

        if grant_type == "refresh_token":
            attributes["INCLUDE_NEW_REFRESH_TOKEN"] = settings["refresh_token_rotation"]

        extensions: list[Any] = []
        if grant_type == "authorization_code" and pkce:
            extensions.append(pkce)

        if grant_type == "authorization_code" and is_oidc_enabled(document):
            extensions.append(
                with_sid(PlaygroundOpenIDCode, sid_supported)(
                    metadata["issuer"], settings["id_token_lifetime"]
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
                    with_sid(cls, sid_supported),
                    RESPONSE_TYPES=cls.RESPONSE_TYPES & listed,
                    issuer=metadata["issuer"],
                    DEFAULT_EXPIRES_IN=settings["id_token_lifetime"],
                ),
                extensions,
            )

    # OAuth 2.0 Multiple Response Type Encoding Practices and Form Post
    # Response Mode apply to every flow of the authorization endpoint.
    server.register_extension(
        PlaygroundResponseModes(metadata["response_modes_supported"])
    )
    if metadata["authorization_response_iss_parameter_supported"]:
        server.register_extension(PlaygroundIssuerParameter(metadata["issuer"]))

    revocation_methods = metadata["revocation_endpoint_auth_methods_supported"]
    jwt_methods = set(auth_methods)
    if settings["revocation_enabled"]:
        jwt_methods |= set(revocation_methods)

    for method, auth_cls in ASSERTION_METHODS.items():
        if method not in jwt_methods:
            continue

        server.register_client_auth_method(
            method,
            auth_cls(
                metadata["token_endpoint_auth_signing_alg_values_supported"],
                metadata["issuer"],
                settings["outbound_private_addresses"],
            ),
        )

    # Per OIDC Registration §2, a client may require one algorithm for its
    # assertions at the token endpoint.
    server.register_extension(TokenEndpointAuthSigningAlg())

    if settings["revocation_enabled"]:
        server.register_endpoint(
            configured(RevocationEndpoint, CLIENT_AUTH_METHODS=list(revocation_methods))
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


def get_server() -> PlaygroundAuthorizationServer:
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


class BearerTokenValidator(SQLAlchemyBearerTokenValidator[Token]):
    session = db.session
    token_model = Token


require_oauth: ResourceProtector[Token] = ResourceProtector()
require_oauth.register_token_validator(BearerTokenValidator())
require_oauth.register_extension(FormEncodedBodyToken())
