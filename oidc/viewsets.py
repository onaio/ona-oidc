"""
oidc Viewsets module
"""

import importlib
import logging
import math
import re
import secrets
import time
import traceback
from datetime import UTC, datetime, timedelta
from typing import List, Mapping, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.contrib.auth import logout as logout_backend
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.db.models import Q
from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseRedirect,
)
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.utils.translation import gettext as _
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables

import jwt
from jwt.exceptions import PyJWTError
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.reverse import reverse

import oidc.settings as default
from oidc.client import (
    ID_TOKEN_LEEWAY_SECONDS,
    REDIRECT_AFTER_AUTH,
    NoJSONWebKeyFound,
    NonceVerificationFailed,
    OpenIDClient,
    TokenVerificationFailed,
    UserInfoRequestFailed,
)
from oidc.login_binding import (
    claim_login_binding,
    has_login_binding,
    login_browser_cookie_name,
    login_browser_id,
    mint_login_browser_id,
    release_login_binding,
    set_login_binding_timeout,
    state_cache_key,
)
from oidc.renderers import SensitiveTemplateHTMLRenderer
from oidc.utils import (
    authenticate_sso,
    email_claim_is_unverified,
    email_usename_to_url_safe,
    get_login_query_param_allowlist,
    get_logout_query_param_allowlist,
    get_viewset_config,
    has_email_address,
    is_safe_login_redirect,
    is_token,
    replace_characters_in_username,
    str_to_bool,
    without_blank_emails,
)

default_config = getattr(default, "OPENID_CONNECT_VIEWSET_CONFIG", {})
SSO_COOKIE_NAME = "SSO"

# Lifetime of the SSO cookie's JWT when SSO_COOKIE_MAX_AGE is not set
# (i.e. the browser cookie is a session cookie). The JWT must expire on
# its own: the cookie value is a bearer credential that can be replayed
# through the `SSO` header long after the browser session ends.
SSO_JWT_DEFAULT_MAX_AGE = 60 * 60 * 24 * 7  # 7 days

# Hidden field on oidc_user_data_entry.html that marks a re-POST to the
# callback URL. It only selects the re-submit path, which skips the
# auth-code exchange. It is not a security boundary, since anyone can
# send it. The single-use login continuation is the boundary.
USERNAME_FORM_MARKER_FIELD = "from_username_form"
USERNAME_FORM_MARKER_VALUE = "1"

# Hidden field on oidc_user_data_entry.html holding a single-use key for
# the server-side stash of an already-verified ID token. The token's
# nonce is consumed on first verification, so the re-submit continues
# from this stash instead of verifying the token a second time.
LOGIN_CONTINUATION_FIELD = "login_continuation"
_LOGIN_CONTINUATION_PREFIX = "oidc:continuation:"
_LOGIN_CONTINUATION_KEY_BYTES = 32
_LOGIN_CONTINUATION_KEY_PATTERN = re.compile(
    rf"[A-Za-z0-9_-]{{{math.ceil(_LOGIN_CONTINUATION_KEY_BYTES * 4 / 3)}}}"
)

# Defaults used when FIELD_VALIDATION_REGEX has no "username" entry.
# Kept conservative so the rendered form matches the legacy template
# behaviour for deployments that haven't customized validation.
DEFAULT_USERNAME_PATTERN = r"^[A-Za-z0-9_]*$"
DEFAULT_USERNAME_HELP_TEXT = "Username should not contain . @ - symbols"

logger = logging.getLogger(__name__)


@method_decorator(sensitive_post_parameters(), name="dispatch")
class BaseOpenIDConnectViewset(viewsets.ViewSet):
    """
    BaseOpenIDConnectViewset: Base viewset that implements login and logout
    Open ID Connect Functionality.
    """

    permission_classes = [permissions.AllowAny]
    renderer_classes = [JSONRenderer, SensitiveTemplateHTMLRenderer]
    user_model = None

    def perform_authentication(self, request):
        if getattr(self, "action", None) == "session":
            return
        return super().perform_authentication(request)

    @sensitive_variables()
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        config = get_viewset_config()
        self.jwt = config.get("JWT_SECRET_KEY", "")
        self.required_fields = config.get(
            "REQUIRED_USER_CREATION_FIELDS",
            default_config["REQUIRED_USER_CREATION_FIELDS"],
        )
        self.user_creation_fields = config.get(
            "USER_CREATION_FIELDS", default_config["USER_CREATION_FIELDS"]
        )
        self.user_default_fields = config.get("USER_DEFAULTS", {})
        self.map_claim_to_model = config.get(
            "MAP_CLAIM_TO_MODEL", default_config["MAP_CLAIM_TO_MODEL"]
        )
        self.use_sso = str_to_bool(config.get("USE_SSO_COOKIE", True))
        self.sso_cookie = config.get(
            "SSO_COOKIE_DATA", default_config["SSO_COOKIE_DATA"]
        )
        self.jwt_algorithm = config.get(
            "JWT_ALGORITHM", default_config["JWT_ALGORITHM"]
        )
        self.split_name_claim = config.get(
            "SPLIT_NAME_CLAIM", default_config["SPLIT_NAME_CLAIM"]
        )
        self.use_email_as_username = config.get(
            "USE_EMAIL_USERNAME", default_config["USE_EMAIL_USERNAME"]
        )
        self.cookie_max_age = config.get("SSO_COOKIE_MAX_AGE")
        self.cookie_domain = config.get("SSO_COOKIE_DOMAIN", "localhost")
        self.cookie_secure = config.get(
            "SSO_COOKIE_SECURE",
            default_config.get("SSO_COOKIE_SECURE"),
        )
        self.cookie_samesite = config.get(
            "SSO_COOKIE_SAMESITE",
            default_config.get("SSO_COOKIE_SAMESITE", "Lax"),
        )
        self.cookie_httponly = str_to_bool(
            config.get(
                "SSO_COOKIE_HTTPONLY",
                default_config.get("SSO_COOKIE_HTTPONLY", True),
            )
        )
        self.cookie_path = config.get(
            "SSO_COOKIE_PATH",
            default_config.get("SSO_COOKIE_PATH", "/"),
        )
        if self.cookie_samesite == "None" and not self._resolve_cookie_secure():
            raise ImproperlyConfigured(
                "SSO_COOKIE_SAMESITE='None' requires Secure=True; "
                "set SSO_COOKIE_SECURE=True or SESSION_COOKIE_SECURE=True."
            )
        self.use_auth_backend = str_to_bool(config.get("USE_AUTH_BACKEND", False))
        self.auth_backend = config.get(
            "AUTH_BACKEND", "django.contrib.auth.backends.ModelBackend"
        )
        self.unique_user_filter_fields = config.get(
            "USER_UNIQUE_FILTER_FIELDS", default_config["USER_UNIQUE_FILTER_FIELDS"]
        )
        self.replaceable_username_characters = config.get(
            "REPLACE_USERNAME_CHARACTERS", default_config["REPLACE_USERNAME_CHARACTERS"]
        )
        self.username_char_replacement = config.get(
            "USERNAME_REPLACEMENT_CHARACTER",
            default_config["USERNAME_REPLACEMENT_CHARACTER"],
        )
        self.field_validation_regex = config.get(
            "FIELD_VALIDATION_REGEX", default_config["FIELD_VALIDATION_REGEX"]
        )
        self.auto_create_user = str_to_bool(
            config.get("AUTO_CREATE_USER", default_config["AUTO_CREATE_USER"])
        )

    def sso_cookie_domain(self, auth_server: object) -> Optional[str]:
        """Domain of the SSO cookie that ``auth_server``'s logins set.

        Subclasses that set or delete the SSO cookie themselves must use it
        so their cookie matches the one this viewset sets.
        """
        auth_servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", {})
        domain: Optional[str] = auth_servers.get(auth_server, {}).get(
            "SSO_COOKIE_DOMAIN", self.cookie_domain
        )
        return domain

    @sensitive_variables()
    def _get_client(self, auth_server: str) -> Optional[OpenIDClient]:
        auth_config = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", {})

        if auth_server in auth_config:
            return OpenIDClient(auth_server)
        return None

    def _resolve_cookie_secure(self) -> bool:
        if self.cookie_secure is not None:
            return bool(self.cookie_secure)
        return bool(getattr(settings, "SESSION_COOKIE_SECURE", False))

    @action(methods=["GET"], detail=False)
    def login(self, request: HttpRequest, **kwargs: dict) -> HttpResponse:
        auth_server = kwargs.get("auth_server")
        client = self._get_client(auth_server=auth_server)
        if client:
            allowlist = get_login_query_param_allowlist(auth_server) - {"next"}
            extra_params = {
                key: value
                for key, value in request.query_params.items()
                if key in allowlist
            }
            raw_next = request.query_params.get("next")
            redirect_after = (
                raw_next
                if is_safe_login_redirect(raw_next, auth_server, request)
                else None
            )
            if raw_next and redirect_after is None:
                logger.warning(
                    "Rejected unsafe ?next=%r for auth_server=%r",
                    raw_next,
                    auth_server,
                )
            response = client.login(
                redirect_after=redirect_after,
                extra_params=extra_params,
            )
            if client.enforce_browser_binding:
                login_query = parse_qs(urlparse(response.url).query)
                state = login_query["state"][0]
                browser_id = login_browser_id(request.COOKIES, client.response_mode)
                is_new_browser = browser_id is None
                if is_new_browser:
                    browser_id = mint_login_browser_id()
                if not self._claim_login_binding(browser_id, state):
                    self._forget_login_start(login_query)
                    logger.warning(
                        "Refused login start for auth_server=%r: the browser "
                        "has too many pending logins, or the cache write failed",
                        auth_server,
                    )
                    return Response(
                        {
                            "error": _(
                                "Too many sign-ins are in progress in this "
                                "browser. Finish one, or wait a while, then "
                                "try again."
                            ),
                            "error_title": _("Too many sign-ins in progress"),
                        },
                        status=status.HTTP_429_TOO_MANY_REQUESTS,
                        template_name="oidc/oidc_unrecoverable_error.html",
                    )
                if is_new_browser:
                    # form_post callbacks are cross-site POSTs from the
                    # IdP, which browsers strip Lax cookies from. Browsers
                    # only accept SameSite=None cookies over HTTPS. A
                    # session cookie never expires under a pending login,
                    # and later starts leave it unchanged.
                    samesite = "None" if client.response_mode == "form_post" else "Lax"
                    response.set_cookie(
                        login_browser_cookie_name(client.response_mode),
                        browser_id,
                        httponly=True,
                        secure=samesite == "None" or request.is_secure(),
                        samesite=samesite,
                        path="/",
                    )
            # Delete only csrftoken for the current domain
            response.delete_cookie(
                "csrftoken",
                domain=getattr(settings, "CSRF_COOKIE_DOMAIN", None)
                or request.get_host().split(":")[0],
                path=getattr(settings, "CSRF_COOKIE_PATH", "/"),
                samesite=getattr(settings, "CSRF_COOKIE_SAMESITE", "Lax"),
            )
            return response
        return HttpResponseBadRequest(
            _("Unable to process OpenID connect login request."),
        )

    @action(
        methods=["GET"],
        detail=False,
        authentication_classes=[],
        renderer_classes=[JSONRenderer],
    )
    def session(self, request: HttpRequest, **kwargs: dict) -> HttpResponse:
        """Return the current SSO-backed browser session, without tokens.

        The action bypasses DRF authentication so anonymous requests get a
        plain JSON 401 instead of a Basic/Digest ``WWW-Authenticate`` challenge.
        Subclasses can add non-secret fields through ``get_session_data`` and
        apply deployment-specific policy through ``is_session_allowed``.
        """
        headers = {"Cache-Control": "no-store"}
        if not self.use_sso:
            return self._session_unauthorized_response(headers)

        try:
            auth = authenticate_sso(request, unique_user_field=self.sso_cookie)
        except PyJWTError:
            auth = None
        if not auth or not self.is_session_allowed(auth[0]):
            return self._session_unauthorized_response(headers)
        return Response(self.get_session_data(auth[0], request), headers=headers)

    def _session_unauthorized_response(self, headers) -> Response:
        return Response(
            {"detail": _("Authentication credentials were not provided.")},
            status=status.HTTP_401_UNAUTHORIZED,
            headers=headers,
        )

    def is_session_allowed(self, user) -> bool:
        """Return whether ``user`` may establish a session."""
        return True

    def get_session_data(self, user, request) -> dict:
        """Return the non-secret session payload for ``user``."""
        return {"username": user.username}

    @action(methods=["GET"], detail=False)
    @sensitive_variables()
    def logout(self, request: HttpRequest, **kwargs: dict) -> HttpResponse:
        auth_server = kwargs.get("auth_server")
        client = self._get_client(auth_server=auth_server)
        if client:
            # Pop (not get) so the token doesn't outlive the session
            # it belonged to. If absent (legacy session predating the
            # callback storing it), the end-session URL falls back to
            # the bare ``client_id`` + ``post_logout_redirect_uri``
            # baked into ``END_SESSION_ENDPOINT``.
            extra_params: dict[str, str] = {}
            # ``session`` is attached by ``SessionMiddleware``; absent in
            # test rigs that build requests via ``APIRequestFactory``
            # without middleware. Treat missing session as "no stashed
            # token" — same fallback as the legacy bare end-session URL.
            session = getattr(request, "session", None)
            id_token_hint = session.pop("oidc_id_token", None) if session else None
            if id_token_hint:
                extra_params["id_token_hint"] = id_token_hint

            allowlist = get_logout_query_param_allowlist(auth_server)
            for key, value in request.query_params.items():
                if key in allowlist and key not in extra_params:
                    # Server-stashed hints (e.g. id_token_hint) win on
                    # collision with caller-supplied query params.
                    extra_params[key] = value

            response = client.logout(extra_params=extra_params or None)

            if self.use_auth_backend:
                logout_backend(request)
            if self.use_sso:
                response.delete_cookie(
                    SSO_COOKIE_NAME,
                    domain=self.sso_cookie_domain(auth_server),
                    path=self.cookie_path,
                    samesite=self.cookie_samesite,
                )

            return response
        return HttpResponseBadRequest(
            _("Unable to process OpenID connect logout request."),
        )

    def _username_field_config(self) -> Tuple[str, str]:
        """
        Return (regex, help_text) for the username field, falling back
        to conservative defaults when FIELD_VALIDATION_REGEX is unset.
        The configured regex is forwarded as-is — HTML5 `pattern` already
        full-matches the input value implicitly, so the contract is that
        deployers supply a single complete pattern (top-level alternation
        with internal anchors will combine with the implicit full-match
        the same way it does in any browser-rendered form).
        """
        cfg = self.field_validation_regex.get("username", {})
        regex = cfg.get("regex") or DEFAULT_USERNAME_PATTERN
        help_text = cfg.get("help_text") or DEFAULT_USERNAME_HELP_TEXT
        return regex, help_text

    def _username_form_response(
        self,
        data: dict,
        **response_kwargs,
    ) -> Response:
        """
        Build a Response for oidc_user_data_entry.html with the username
        regex/help text injected so the form's `pattern`/`title`
        attributes always reflect the deployed FIELD_VALIDATION_REGEX
        config.
        """
        regex, help_text = self._username_field_config()
        merged = {
            **data,
            "username_pattern": regex,
            "username_help_text": help_text,
        }
        return Response(
            merged,
            template_name="oidc/oidc_user_data_entry.html",
            **response_kwargs,
        )

    def _stash_login_continuation(
        self,
        request: HttpRequest,
        client: OpenIDClient,
        id_token: str,
        decoded_id_token: dict,
        user_claims: dict,
        state: Optional[str],
    ) -> str:
        """
        Cache a verified login under a single-use key for the username
        form to post back.

        The entry lasts ``NONCE_CACHE_TIMEOUT`` seconds at most, and never
        longer than the ID token would still verify. The login's browser
        binding gets the same lifetime. Once the entry expires, a
        re-submit no longer says which login it belongs to, so the
        binding must not keep the browser's place.
        """
        key = secrets.token_urlsafe(_LOGIN_CONTINUATION_KEY_BYTES)
        timeout = client.nonce_cache_timeout
        expires_at = decoded_id_token.get("exp")
        if expires_at is not None:
            # PyJWT reads ``exp`` with int(), so a signed string ``exp``
            # verifies too. A non-positive timeout makes the cache drop
            # the entry.
            timeout = min(
                timeout,
                int(int(expires_at) + ID_TOKEN_LEEWAY_SECONDS - time.time()),
            )
        cache.set(
            f"{_LOGIN_CONTINUATION_PREFIX}{key}",
            {
                "auth_server": client.auth_server,
                "id_token": id_token,
                "decoded_id_token": decoded_id_token,
                "user_claims": user_claims,
                "state": state,
            },
            timeout,
        )
        if client.enforce_browser_binding:
            set_login_binding_timeout(
                login_browser_id(request.COOKIES, client.response_mode),
                state,
                timeout,
            )
        return key

    def _pop_login_continuation(self, client: OpenIDClient, key: str) -> Optional[dict]:
        """
        Return and delete the continuation cached under ``key`` for this
        provider, or None.
        """
        if not isinstance(key, str) or not _LOGIN_CONTINUATION_KEY_PATTERN.fullmatch(
            key
        ):
            return None
        cache_key = f"{_LOGIN_CONTINUATION_PREFIX}{key}"
        continuation = cache.get(cache_key)
        if continuation is None or not cache.delete(cache_key):
            return None
        if continuation.get("auth_server") != client.auth_server:
            return None
        return continuation

    def _retry_authentication_response(self) -> Response:
        """The 401 page that asks the user to sign in again."""
        return Response(
            {
                "error": _(
                    "Unable to validate authentication request; Kindly retry authentication process."
                ),
                "error_title": _("Authentication request verification failed"),
            },
            status=status.HTTP_401_UNAUTHORIZED,
            template_name="oidc/oidc_unrecoverable_error.html",
        )

    def _check_user_uniqueness(self, user_data: dict) -> Optional[str]:
        """
        Helper function that checks if the supplied user data is unique. If user_data does not
        contain the unique user field the assumption is that the user
        exists.
        """
        for user_field in self.unique_user_filter_fields:
            if user_data.get(user_field):
                unique_field_value = user_data.get(user_field)
                unique_field = user_field + "__iexact"
                filter_kwargs = {unique_field: unique_field_value}
                if self.user_model.objects.filter(**filter_kwargs).count() > 0:
                    return user_field
        return None

    def generate_successful_response(
        self, request, user, redirect_after=None, auth_server=None
    ) -> HttpResponse:
        """
        Generates a success response for a successful Open ID Connect
        Authentication request
        """
        config = getattr(settings, "OPENID_CONNECT_VIEWSET_CONFIG", {})
        # Resolution order for the post-auth landing URL:
        #   1. explicit `redirect_after` (per-request, from id_token claim
        #      or memcached-cached `next=`) — highest priority
        #   2. per-provider TARGET_URL_AFTER_AUTH on
        #      OPENID_CONNECT_AUTH_SERVERS[auth_server]
        #   3. global REDIRECT_AFTER_AUTH on OPENID_CONNECT_VIEWSET_CONFIG
        # Lets multi-tenant deployments give each provider its own landing
        # page without mutating a shared global default.
        per_provider_target = None
        if auth_server:
            auth_servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", {})
            per_provider_target = auth_servers.get(auth_server, {}).get(
                "TARGET_URL_AFTER_AUTH"
            )
        response = HttpResponseRedirect(
            redirect_after or per_provider_target or config.get("REDIRECT_AFTER_AUTH")
        )

        secret_key = config.get("JWT_SECRET_KEY")
        if self.use_sso and not secret_key:
            # Without this check, PyJWT turns a missing secret + missing
            # algorithm into an unsigned (alg=none) token. Raised before
            # login() so the config error does not leave an established
            # session behind the error response.
            raise ImproperlyConfigured(
                "USE_SSO_COOKIE requires OPENID_CONNECT_VIEWSET_CONFIG"
                "['JWT_SECRET_KEY'] to be set."
            )

        if self.use_auth_backend:
            login(request, user, backend=self.auth_backend)

        if self.use_sso:
            sso_value = getattr(user, self.sso_cookie, getattr(user, "email", ""))
            # JWT timestamps are UTC by definition; timezone.now() is naive
            # local time under USE_TZ=False, which PyJWT would read as UTC.
            issued_at = datetime.now(UTC)
            jwt_max_age = (
                SSO_JWT_DEFAULT_MAX_AGE
                if self.cookie_max_age is None
                else self.cookie_max_age
            )
            sso_cookie = jwt.encode(
                {
                    self.sso_cookie: sso_value,
                    "iat": issued_at,
                    "exp": issued_at + timedelta(seconds=jwt_max_age),
                },
                secret_key,
                self.jwt_algorithm,
            )
            response.set_cookie(
                SSO_COOKIE_NAME,
                value=sso_cookie,
                max_age=self.cookie_max_age,
                domain=self.sso_cookie_domain(auth_server),
                path=self.cookie_path,
                httponly=self.cookie_httponly,
                secure=self._resolve_cookie_secure(),
                samesite=self.cookie_samesite,
            )

        return response

    def map_claims_to_model_field(self, user_data) -> dict:
        """
        Maps claims to the appropriate field for model ingestion
        """
        data = {}
        for k, v in user_data.items():
            if k in self.map_claim_to_model:
                data[self.map_claim_to_model[k]] = v
            else:
                data[k] = v

        # Split the name claim into `first_name` & `last_name`
        if (self.split_name_claim and "name" in user_data.keys()) and (
            "first_name" not in data.keys() or "last_name" not in data.keys()
        ):
            split_name = user_data["name"].split(" ")
            data["first_name"] = " ".join(split_name[:1])
            data["last_name"] = " ".join(split_name[1:])
        return data

    def validate_fields(self, data: dict) -> dict:
        for k, v in data.items():
            if k in self.field_validation_regex:
                field_validation_regex = self.field_validation_regex[k]
                regex = re.compile(field_validation_regex.get("regex"))
                if regex and not regex.search(data[k]):
                    logger.info(f"Invalid `{k}` value `{data[k]}`")
                    raise ValueError(
                        field_validation_regex.get("help_text")
                        or f"Invalid `{k}` value `{data[k]}`"
                    )

    def _get_user_group_defaults(self, email: Optional[str]) -> dict:
        user_default = self.user_default_fields.get("default", {})
        if not email:
            return user_default

        groups = [key for key in self.user_default_fields.keys() if key != "default"]
        for group in groups:
            match = re.match(group, email)
            if match:
                user_default = self.user_default_fields[group]
                break

        return user_default

    def _clean_user_data(self, user_data) -> Tuple[dict, Optional[list]]:
        user_data = {
            k: v for k, v in user_data.items() if k in self.user_creation_fields
        }
        missing_fields = set(self.required_fields).difference(set(user_data.keys()))

        # Use last_name as first_name if first_name is missing
        if "first_name" in missing_fields and "last_name" in user_data:
            user_data["first_name"] = user_data["last_name"]
            missing_fields.remove("first_name")

        # use email as username if username is missing or username is invalid
        if self.use_email_as_username:
            username_regex = re.compile(
                self.field_validation_regex["username"].get("regex")
            )
            if (
                "username" in missing_fields
                or not username_regex.search(user_data["username"])
            ) and "email" in user_data:
                username = replace_characters_in_username(
                    email_usename_to_url_safe(user_data["email"]),
                    self.replaceable_username_characters,
                    self.username_char_replacement,
                )

                # Validate retrieved username matches regex
                if "username" in self.field_validation_regex and username_regex.search(
                    username
                ):
                    user_data["username"] = username
                    if "username" in missing_fields:
                        missing_fields.remove("username")

        return user_data, missing_fields

    def _email_is_unverified(
        self, client: OpenIDClient, claims: dict, user_data: dict
    ) -> bool:
        """
        Return ``True`` when the check is on, ``user_data`` has an address,
        and the claims don't mark it verified.
        """
        if not client.check_email_verified:
            return False
        if not has_email_address(user_data):
            return False
        return email_claim_is_unverified(claims, client.require_verified_email)

    def _unverified_email_response(self) -> Response:
        return Response(
            {
                "error": _(
                    "Your email address is not verified. Verify it with your "
                    "identity provider, then sign in again."
                ),
                "error_title": _("Email address not verified"),
            },
            status=status.HTTP_401_UNAUTHORIZED,
            template_name="oidc/oidc_unrecoverable_error.html",
        )

    @staticmethod
    def _claim_login_binding(browser_id: str, state: str) -> bool:
        """A cache error refuses the start, as a failed claim does. The
        cache backends raise no common error type."""
        try:
            return claim_login_binding(browser_id, state)
        except Exception as exc:
            logger.warning("Login binding claim failed: %s", type(exc).__name__)
            return False

    def _forget_login_start(self, login_query: dict) -> None:
        """Delete the state and nonce entries that login() cached. When the
        cache is down, the entries expire on their own."""
        nonce = login_query.get("nonce", [None])[0]
        try:
            self._clear_login_states({"state": login_query["state"][0]})
            if is_token(nonce):
                cache.delete(nonce)
        except Exception as exc:
            logger.warning("Login start cleanup failed: %s", type(exc).__name__)

    def _clear_login_states(self, server_response: dict) -> None:
        """Clear cached login states

        :param server_response: Response from authorization server
        """
        state = server_response.get("state")
        if is_token(state):
            cache.delete(state_cache_key(state))

    @staticmethod
    def _expire_login_binding(
        client: OpenIDClient,
        request_cookies: Mapping[str, str],
        state: Optional[str],
    ) -> None:
        """End a finished login attempt's binding.

        The callback calls this when it raises, and on every response
        after the binding check except the username form. The spent
        state cannot pass the binding check again, and its slot is free
        for the next start. The browser's other pending logins keep
        their bindings.
        """
        if not client.enforce_browser_binding:
            return
        release_login_binding(
            login_browser_id(request_cookies, client.response_mode), state
        )

    @action(methods=["POST", "GET"], detail=False)
    @sensitive_variables()
    def callback(self, request: HttpRequest, **kwargs: dict) -> HttpResponse:
        # _callback_response fills this in once the request passes the
        # browser binding check.
        bound = {}
        continues = False
        try:
            response = self._callback_response(request, bound, **kwargs)
            # Only the username form keeps the sign-in going. Its
            # response carries a continuation for the browser to post back.
            data = getattr(response, "data", None)
            continues = isinstance(data, dict) and LOGIN_CONTINUATION_FIELD in data
            return response
        finally:
            if bound and not continues:
                self._expire_login_binding(
                    bound["client"], request.COOKIES, bound["state"]
                )

    @sensitive_variables()
    def _callback_response(  # noqa
        self, request: HttpRequest, bound: dict, **kwargs: dict
    ) -> HttpResponse:
        auth_server = kwargs.get("auth_server")
        client = self._get_client(auth_server=auth_server)
        user = redirect_after = code_verifier = None
        continuation = decoded_id_token = fetched_claims = None
        server_response = {}

        if client:
            # The username-entry form re-POSTs to the callback URL with
            # the original (already-consumed) ?code= still on the URL
            # because action="" preserves the query string. Detect that
            # specific re-submit via the hidden marker the form sets and
            # continue from the ID token stashed when the form was
            # rendered instead of re-exchanging the stale code (which 400s
            # from the IdP as invalid_code).
            is_username_form_resubmit = (
                request.method == "POST"
                and request.data.get(USERNAME_FORM_MARKER_FIELD)
                == USERNAME_FORM_MARKER_VALUE
            )
            if is_username_form_resubmit:
                continuation_key = request.data.get(LOGIN_CONTINUATION_FIELD)
                if not continuation_key:
                    logger.warning(
                        "The username form posted no %s. A template override "
                        "may still post id_token instead.",
                        LOGIN_CONTINUATION_FIELD,
                    )
                continuation = self._pop_login_continuation(client, continuation_key)
                if continuation is None:
                    return self._retry_authentication_response()
                # The stashed `state` binds the re-submit to the login that
                # rendered the form, and lets the success path's
                # _clear_login_states drop the PKCE cache entry that
                # client.login() wrote.
                server_response = {
                    "id_token": continuation["id_token"],
                    "state": continuation.get("state"),
                }
            elif client.response_mode == "form_post":
                server_response = request.data

            elif client.response_mode == "query":
                server_response = request.query_params

            state_value = server_response.get("state")
            if client.enforce_browser_binding and not has_login_binding(
                login_browser_id(request.COOKIES, client.response_mode),
                state_value,
            ):
                # This runs before the callback consults any cache
                # entry or touches the token. The callback only honours
                # an authorization response in the browser whose login()
                # minted its state (login CSRF, RFC 9700 §4.7).
                logger.warning(
                    "Rejected authorization response not bound to this "
                    "browser for auth_server=%r",
                    auth_server,
                )
                return Response(
                    {
                        "error": _(
                            "This sign-in was not started in this browser. "
                            "Kindly retry the authentication process."
                        ),
                        "error_title": _("Authentication request verification failed"),
                    },
                    status=status.HTTP_401_UNAUTHORIZED,
                    template_name="oidc/oidc_unrecoverable_error.html",
                )
            bound.update(client=client, state=state_value)
            if client.use_pkce and state_value:
                if not is_token(state_value):
                    # login() did not make it, and it may not be a valid
                    # cache key.
                    return self._retry_authentication_response()
                # Get the original code verifier for PKCE flow. We only
                # consult the namespaced key — never the raw state value
                # — so an attacker who reaches this branch with a
                # chosen `state` cannot probe arbitrary keys (e.g.
                # session IDs) for existence via cache-hit timing.
                code_verifier = cache.get(state_cache_key(state_value))

                if code_verifier is None:
                    logger.error("PKCE code verifier not found in cache")
                    return self._retry_authentication_response()

            id_token = server_response.get("id_token")
            user_tokens = {}
            if not id_token and server_response.get("code"):
                try:
                    user_tokens = client.retrieve_tokens_using_auth_code(
                        server_response.get("code"), code_verifier=code_verifier
                    )
                except TokenVerificationFailed:
                    return Response(
                        {
                            "error": _(
                                "Unable to retrieve ID Token. Kindly retry authentication process."
                            ),
                            "error_title": _(
                                "Authentication request verification failed"
                            ),
                        },
                        status=status.HTTP_401_UNAUTHORIZED,
                        template_name="oidc/oidc_unrecoverable_error.html",
                    )

            if user_tokens or id_token:
                try:
                    id_token = id_token or user_tokens.get("id_token")
                    decoded_id_token = (
                        continuation["decoded_id_token"]
                        if continuation
                        else client.verify_and_decode_id_token(id_token)
                    )
                    # Stash the raw id_token in the Django session so
                    # the logout action below can replay it as
                    # `id_token_hint` on the Keycloak end-session URL.
                    # Without it, Keycloak 18+ shows the logout-confirm
                    # screen even when `client_id` + a whitelisted
                    # `post_logout_redirect_uri` are passed.
                    # ``session`` is attached by ``SessionMiddleware``;
                    # absent in callback rigs that build requests via
                    # ``APIRequestFactory`` without middleware, so guard
                    # the write the same way ``logout`` guards the read.
                    callback_session = getattr(request, "session", None)
                    if id_token and callback_session is not None:
                        callback_session["oidc_id_token"] = id_token
                    if continuation:
                        # A re-submit has no access token to fetch userinfo.
                        fetched_claims = continuation["user_claims"]
                    else:
                        fetched_claims = client.tokens_to_user_info(
                            self.map_claims_to_model_field(decoded_id_token),
                            id_token,
                            user_tokens.get("access_token"),
                        )
                        if not isinstance(fetched_claims, dict):
                            logger.warning(
                                "Login rejected: userinfo response is not a JSON object"
                            )
                            return self._retry_authentication_response()
                    user_claims = dict(fetched_claims)
                    if user_claims.get(REDIRECT_AFTER_AUTH):
                        redirect_after = user_claims.pop(REDIRECT_AFTER_AUTH)
                    user_data = without_blank_emails(
                        self.map_claims_to_model_field(user_claims)
                    )
                    # Custom username provided by the user in case
                    # a user with the same preferred username already exists
                    provided_username = request.data.get("username")
                    if isinstance(provided_username, str) and provided_username:
                        user_data.update({"username": provided_username})
                    if self._email_is_unverified(client, user_claims, user_data):
                        logger.warning("Login rejected: email address not verified")
                        self._clear_login_states(server_response)
                        return self._unverified_email_response()
                    filter_kwargs = None
                    q_objects = Q()

                    if "email" in user_data:
                        filter_kwargs = {"email__iexact": user_data.get("email")}
                    elif "emails" in user_data and user_data["emails"]:
                        emails: List[str] = user_data["emails"]
                        for email in emails:
                            q_objects |= Q(email__iexact=email)
                        user_data["email"] = user_data["emails"][0]

                    if (
                        filter_kwargs
                        and self.user_model.objects.filter(**filter_kwargs).exists()
                    ):
                        user = self.user_model.objects.get(**filter_kwargs)

                    elif (
                        q_objects and self.user_model.objects.filter(q_objects).exists()
                    ):
                        user = self.user_model.objects.get(q_objects)

                    if not user and not self.auto_create_user:
                        self._clear_login_states(server_response)
                        response = Response(
                            {
                                "error": _(
                                    "The request is not authorized. Please contact the administrator."
                                ),
                                "error_title": _("Request not authorized"),
                            },
                            status=status.HTTP_401_UNAUTHORIZED,
                            template_name="oidc/oidc_unrecoverable_error.html",
                        )
                        return response

                    if not user:
                        user_data, missing_fields = self._clean_user_data(user_data)
                        if missing_fields:
                            if (
                                len(missing_fields) == 1
                                and list(missing_fields)[0] == "username"
                            ):
                                data = {
                                    LOGIN_CONTINUATION_FIELD: self._stash_login_continuation(
                                        request,
                                        client,
                                        id_token,
                                        decoded_id_token,
                                        fetched_claims,
                                        server_response.get("state"),
                                    )
                                }
                                logger.info(
                                    "Rendering the username form: missing username"
                                )
                                return self._username_form_response(data)
                            else:
                                missing_fields = ", ".join(missing_fields)
                                logger.error(f"missing fields: {missing_fields}")
                                return Response(
                                    {
                                        "error": _(
                                            "Missing required fields: %(fields)s"
                                        )
                                        % {"fields": missing_fields},
                                        "error_title": _("Missing details in ID Token"),
                                    },
                                    status=status.HTTP_400_BAD_REQUEST,
                                    template_name="oidc/oidc_unrecoverable_error.html",
                                )
                        else:
                            field = self._check_user_uniqueness(user_data)
                            if field:
                                data = {
                                    LOGIN_CONTINUATION_FIELD: self._stash_login_continuation(
                                        request,
                                        client,
                                        id_token,
                                        decoded_id_token,
                                        fetched_claims,
                                        server_response.get("state"),
                                    ),
                                    "error": f"{field.capitalize()} field is already in use.",
                                }
                                logger.info(data["error"])
                                return self._username_form_response(data)

                        self.validate_fields(user_data)

                        create_data = {
                            **self._get_user_group_defaults(user_data.get("email")),
                            **user_data,
                        }

                        user = self.create_login_user(create_data)
                except ValueError as e:
                    stack_trace = traceback.format_exc()
                    logger.info("ValueError")
                    logger.info(stack_trace)
                    # A username form needs verified claims to stash.
                    if fetched_claims is None:
                        return self._retry_authentication_response()
                    return self._username_form_response(
                        {
                            "error": str(e),
                            LOGIN_CONTINUATION_FIELD: self._stash_login_continuation(
                                request,
                                client,
                                id_token,
                                decoded_id_token,
                                fetched_claims,
                                server_response.get("state"),
                            ),
                        },
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                except jwt.exceptions.InvalidTokenError as e:
                    # PyJWT messages are static strings; no token
                    # material reaches the log.
                    logger.warning("ID token rejected: %s: %s", type(e).__name__, e)
                    return Response(
                        {
                            "error": _("ID Token is invalid or has expired."),
                            "error_title": _("Invalid ID Token"),
                        },
                        status=status.HTTP_401_UNAUTHORIZED,
                        template_name="oidc/oidc_unrecoverable_error.html",
                    )
                except (
                    NonceVerificationFailed,
                    NoJSONWebKeyFound,
                    TokenVerificationFailed,
                    UserInfoRequestFailed,
                ) as e:
                    logger.warning("Login rejected: %s", e)
                    return self._retry_authentication_response()
                else:
                    if user:
                        user.last_login = timezone.now()
                        user.save(update_fields=["last_login"])
                        self._clear_login_states(server_response)
                        response = self.generate_successful_response(
                            request,
                            user,
                            redirect_after=redirect_after,
                            auth_server=auth_server,
                        )
                        return response
        auth_servers = list(settings.OPENID_CONNECT_AUTH_SERVERS.keys())
        default_auth_server = auth_servers[0] if auth_servers else "default"
        return Response(
            {
                "error": _("Unable to process OpenID connect authentication request."),
                "error_title": _(
                    "Unable to process OpenID connect authentication request."
                ),
                "login_url": reverse(
                    "oidc:openid_connect_login",
                    kwargs={"auth_server": default_auth_server},
                ),
            },
            status=status.HTTP_400_BAD_REQUEST,
            template_name="oidc/oidc_unrecoverable_error.html",
        )

    def create_login_user(self, user_data: dict):
        """
        Function used to create a login user from the information retrieved
        from the ID Token
        """
        raise NotImplementedError()

    def _create_user_with_unusable_password(self, user_data: dict):
        # Claims and USER_DEFAULTS must never give an SSO user a local password
        user = self.user_model(**user_data)
        user.set_unusable_password()
        user.save(force_insert=True)
        return user


class UserModelOpenIDConnectViewset(BaseOpenIDConnectViewset):
    """
    OpenID Connect Viewset that utilizes the user model to create/retrieve
    request user account
    """

    user_model = get_user_model()

    def create_login_user(self, user_data: dict):
        return self._create_user_with_unusable_password(user_data)


class RapidProOpenIDConnectViewset(BaseOpenIDConnectViewset):
    """
    OpenID Connect Viewset tailored to work with
    RapidPro(https://github.com/rapidpro/rapidpro)
    """

    user_model = get_user_model()

    def create_login_user(self, user_data: dict):
        Org = importlib.import_module("temba").orgs.models.Org
        org_name = user_data.pop("username")
        user_data["username"] = user_data.get("email")

        org_data = {
            "name": org_name,
            "slug": Org.get_unique_slug(org_name),
            "brand": settings.DEFAULT_BRAND,
            "timezone": f"{timezone.utc}",
        }
        user = self._create_user_with_unusable_password(user_data)

        language = self.request.branding.get("language", settings.DEFAULT_LANGUAGE)
        user_settings = user.get_settings()
        user_settings.language = language
        user_settings.save()

        org_data.update({"created_by": user, "modified_by": user})
        org = Org.objects.create(**org_data)
        org.administrators.add(user)
        branding = org.get_branding()
        org.initialize(
            branding=branding, topup_size=branding.get("welcome_topup", 1000)
        )

        return user
