import logging
import math
import re
import secrets
import time
from collections.abc import Mapping
from typing import Any, Iterable, List, Optional
from urllib.parse import unquote_plus

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.cache.backends.db import DatabaseCache
from django.core.cache.backends.dummy import DummyCache
from django.core.exceptions import ImproperlyConfigured
from django.db import connections, router
from django.http import HttpRequest
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.module_loading import import_string
from django.views.decorators.debug import sensitive_variables

import jwt
from jwt.exceptions import InvalidTokenError

import oidc.settings as default

logger = logging.getLogger(__name__)


@sensitive_variables()
def authenticate_sso(request, unique_user_field: str = "email"):
    config = getattr(settings, "OPENID_CONNECT_VIEWSET_CONFIG", {})
    secret_key = config.get("JWT_SECRET_KEY", "")
    algorithm = config.get("JWT_ALGORITHM", "HS256")
    sso = request.META.get("HTTP_SSO") or request.COOKIES.get("SSO")
    if not sso:
        return None

    if not secret_key:
        # Fail loudly rather than verify against a guessable default.
        # Older PyJWT versions accept an empty HMAC key, which would make
        # every SSO token forgeable; newer ones raise InvalidKeyError on
        # each request instead. Neither is an acceptable failure mode.
        raise ImproperlyConfigured(
            "OPENID_CONNECT_VIEWSET_CONFIG['JWT_SECRET_KEY'] must be set "
            "to verify SSO tokens."
        )

    try:
        # A token without exp would be a forever-credential: tokens minted
        # before 2.11 carried none, and are rejected here. Their holders
        # simply go through the OIDC login flow once more.
        jwt_payload = jwt.decode(
            sso,
            secret_key,
            algorithms=[algorithm],
            options={"require": ["exp"]},
        )
        unique_user_value = jwt_payload.get(unique_user_field)
        if unique_user_value is None and unique_user_field != "email":
            # Older SSO cookies always used the "email" claim name, even when
            # SSO_COOKIE_DATA pointed at a different user model field.
            unique_user_value = jwt_payload.get("email")
        if unique_user_value is None or _is_blank_str(unique_user_value):
            return None
        user = (
            get_user_model()
            .objects.filter(**{unique_user_field: unique_user_value})
            .first()
        )
        if user and user.is_active:
            return (user, True)
    except InvalidTokenError:
        # Bad signature, malformed value, expired token, wrong audience …
        # are all an authentication miss, never a server error. Key/config
        # problems (InvalidKeyError) are not InvalidTokenError subclasses
        # and still propagate.
        pass
    return None


TRUE_STRINGS = frozenset({"true", "1", "yes", "on"})
FALSE_STRINGS = frozenset({"false", "0", "no", "off"})


def str_to_bool(val):
    if not isinstance(val, str):
        return val
    normalized = val.strip().lower()
    if normalized in TRUE_STRINGS:
        return True
    if normalized in FALSE_STRINGS:
        return False
    raise ImproperlyConfigured(f"Cannot interpret {val!r} as a boolean setting.")


def _is_blank_str(value: object) -> bool:
    """A blank value would match every account stored without one."""
    return isinstance(value, str) and not value.strip()


def _is_nonblank_str(value: object) -> bool:
    return isinstance(value, str) and not _is_blank_str(value)


def without_blank_emails(claims: dict) -> dict:
    """
    Drop an ``email`` that is blank or not a string, and ``emails`` entries
    that are, or the whole ``emails`` claim if it is not a list.
    """
    cleaned = {k: v for k, v in claims.items() if k not in ("email", "emails")}
    if _is_nonblank_str(claims.get("email")):
        cleaned["email"] = claims["email"]
    emails = claims.get("emails")
    addresses = (
        [e for e in emails if _is_nonblank_str(e)] if isinstance(emails, list) else []
    )
    if addresses:
        cleaned["emails"] = addresses
    return cleaned


def has_email_address(claims: dict) -> bool:
    cleaned = without_blank_emails(claims)
    return "email" in cleaned or "emails" in cleaned


def email_claim_is_unverified(claims: dict, require_claim: Any) -> bool:
    """Whether ``claims`` fail to mark their address verified.

    A missing ``email_verified`` claim counts as unverified only when
    ``require_claim`` is set. Some providers send the claim as a string.
    """
    if "email_verified" not in claims:
        return bool(str_to_bool(require_claim))
    verified = claims["email_verified"]
    return not (
        verified is True
        or (isinstance(verified, str) and verified.strip().lower() == "true")
    )


def plain_text(value: Any) -> str:
    """``value`` as the text that it holds. For a member of an enum that
    mixes in ``str`` or ``int``, ``str()`` gives ``Class.MEMBER``, not the
    value that it compares equal to.

    :raises TypeError: for a bool, which Python treats as 1 or 0.
    """
    if isinstance(value, bool):
        raise TypeError("a bool is not text")
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        return int.__repr__(value)
    return str(value)


class CacheWriteFailed(RuntimeError):
    """The cache did not store a new entry, so a flow that needs it fails."""


def parse_bounded_int(value: Any, maximum: int, minimum: int = 1) -> Optional[int]:
    """``value`` as a whole number from ``minimum`` to ``maximum``, or None.
    It reads the time settings and the PKCE verifier length.

    Text of ASCII digits, such as ``"300"``, is accepted, because settings
    often come from the environment. Text with more significant digits than
    ``maximum`` is refused before ``int()``, which raises for more than 4300
    digits. A bool or a fraction is not a whole number. The result is a
    plain int, also for a member of an enum that mixes in ``int``.
    """
    if isinstance(value, str):
        if not (value.isascii() and value.isdigit()):
            return None
        significant = value.lstrip("0") or "0"
        if len(significant) > len(str(maximum)):
            return None
        value = int(significant)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return int(value) if minimum <= value <= maximum else None


def _default_cache_settings() -> Mapping:
    """``CACHES['default']``, or ``{}`` when it or ``CACHES`` is not a
    mapping. The ``oidc.E003`` check reports such a value."""
    caches = getattr(settings, "CACHES", None)
    default = caches.get("default") if isinstance(caches, Mapping) else None
    return default if isinstance(default, Mapping) else {}


def default_cache_is(backend_class) -> bool:
    """Whether the backend of ``CACHES['default']`` is ``backend_class`` or
    a subclass of it. ``backend_class`` can be a tuple of classes. A backend
    path that cannot be imported gives False."""
    path = _default_cache_settings().get("BACKEND", "")
    if not isinstance(path, str):
        return False
    try:
        return issubclass(import_string(path), backend_class)
    except (ImportError, TypeError):
        return False


def cache_problems() -> List[str]:
    """The problems with a default cache that confirms a write or a delete
    that it does not make.

    With ``default_noreply``, pymemcache reports success for an ``add`` or a
    ``delete`` without waiting for the server, and so does pylibmc with the
    ``_noreply`` behavior. pylibmc's ``buffer_requests`` confirms a
    ``delete`` before it sends it. Two requests could then both spend one
    grant or redeem one state. The dummy cache reports success and stores
    nothing, so every step-up fails after the user proves a factor.
    """
    options = _default_cache_settings().get("OPTIONS") or {}
    problems = []
    if isinstance(options, Mapping) and options.get("default_noreply"):
        problems.append("CACHES['default'] must not set OPTIONS['default_noreply']")
    behaviors = options.get("behaviors") if isinstance(options, Mapping) else None
    if isinstance(behaviors, Mapping):
        problems.extend(
            f"CACHES['default'] must not set OPTIONS['behaviors'][{name!r}]"
            for name in ("_noreply", "buffer_requests")
            if behaviors.get(name)
        )
    if default_cache_is(DummyCache):
        problems.append("CACHES['default'] must store entries, not be a DummyCache")
    return problems


def add_query(endpoint: str, names: Iterable[str], query: str) -> str:
    """``endpoint`` with the encoded ``query`` added to the query that it has.

    RFC 6749 section 3.1 forbids a parameter more than once, so a parameter of
    the endpoint whose decoded name is in ``names`` is dropped. The other
    parameters of the endpoint stay as written, and a fragment stays at the
    end.
    """
    names = set(names)
    head, hash_mark, fragment = endpoint.partition("#")
    path, _, endpoint_query = head.partition("?")
    kept = [
        segment
        for segment in endpoint_query.split("&")
        if segment and unquote_plus(segment.partition("=")[0]) not in names
    ]
    return f"{path}?{'&'.join([*kept, query])}{hash_mark}{fragment}"


def cache_is_in_a_transaction() -> bool:
    """Whether the default cache is Django's database cache and its write
    database is not in autocommit mode, such as in a transaction. A rollback
    brings back each entry that the cache deleted since the last commit."""
    if not default_cache_is(DatabaseCache):
        return False
    alias = router.db_for_write(cache.cache_model_class)
    return not connections[alias].get_autocommit()


def add_to_cache(key: str, value: Any, timeout: int, what: str) -> None:
    """Store a new cache entry, or raise :class:`CacheWriteFailed`.

    The result of ``add`` is trusted, and the entry is not read back. A read
    can go to a replica that does not have the entry yet. So a cache that
    :func:`cache_problems` refuses, such as the dummy cache or one with
    ``default_noreply``, raises :class:`CacheWriteFailed` before the write.

    An error from the backend, such as a lost connection, raises
    :class:`CacheWriteFailed` too. Callers then handle an unreachable cache
    as they handle a refused write. The log gives only the error type,
    because the message can contain the key.
    """
    problems = cache_problems()
    if problems:
        logger.error("could not store the %s: %s", what, problems[0])
        raise CacheWriteFailed(f"the cache did not store the {what}")
    try:
        stored = cache.add(key, value, timeout)
    except Exception as error:  # pylint: disable=broad-exception-caught
        logger.error("could not store the %s (%s)", what, type(error).__name__)
        raise CacheWriteFailed(f"the cache did not store the {what}") from None
    if not stored:
        raise CacheWriteFailed(f"the cache did not store the {what}")


def has_passed(deadline: Any) -> bool:
    """Whether ``deadline``, a time stored in a cache entry, has passed.

    Django's database, file and local-memory caches acknowledge the delete of
    an expired entry. A caller that spends an entry with a delete checks this
    after the delete. A missing or unusable deadline counts as passed.
    """
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        return True
    try:
        return not math.isfinite(deadline) or time.time() >= deadline
    except OverflowError:
        # An int too large for a float.
        return True


_TOKEN_BYTES = 32
_TOKEN_PATTERN = re.compile(rf"[A-Za-z0-9_-]{{{math.ceil(_TOKEN_BYTES * 4 / 3)}}}")


def new_token() -> str:
    """A random token that :func:`is_token` accepts."""
    return secrets.token_urlsafe(_TOKEN_BYTES)


def is_token(value: object) -> bool:
    """Whether ``value`` has the shape of a :func:`new_token` result.

    Use it before a value from a request goes into a cache key. Memcached
    refuses long keys and keys with spaces or control characters.
    """
    return isinstance(value, str) and _TOKEN_PATTERN.fullmatch(value) is not None


def email_usename_to_url_safe(email_username):
    return email_username.split("@")[0]


def replace_characters_in_username(
    username, replace_username_characters, username_char_replacement
):
    if replace_username_characters and username_char_replacement is not None:
        for char in list(replace_username_characters):
            username = username.replace(char, username_char_replacement)
    return username


def _is_positive_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def parse_requests_timeout(value, setting: str):
    """
    Return ``value`` as a ``requests`` timeout: a positive number of
    seconds, or a ``(connect, read)`` pair of them.

    :raises ImproperlyConfigured: for anything else. ``requests`` reads
        ``None`` as "wait forever", so it is refused too.
    """
    if isinstance(value, (list, tuple)):
        if len(value) == 2 and all(_is_positive_number(item) for item in value):
            return tuple(value)
    elif _is_positive_number(value):
        return value
    raise ImproperlyConfigured(
        f"{setting} must be a positive number or a (connect, read) pair of "
        f"them, got {value!r}"
    )


def get_viewset_config():
    default_config = getattr(default, "OPENID_CONNECT_VIEWSET_CONFIG", {})
    return getattr(settings, "OPENID_CONNECT_VIEWSET_CONFIG", default_config)


def _coerce_string_iterable(value, key: str, auth_server: str) -> Iterable[str]:
    """Reject string configs for list-typed settings.

    Without this, ``"prompt"`` (a common typo for ``["prompt"]``) silently
    iterates as characters and produces a junk allowlist / hosts set.
    """
    if isinstance(value, str):
        raise ImproperlyConfigured(
            f"OPENID_CONNECT_AUTH_SERVERS[{auth_server!r}][{key!r}] must be "
            f"a list/tuple of strings, got a single string {value!r}. "
            f"Did you mean [{value!r}]?"
        )
    return value


def get_login_query_param_allowlist(auth_server: str) -> frozenset[str]:
    """
    Return the set of query parameter names that the login view is allowed to
    forward to the configured authorization endpoint for ``auth_server``.

    Configured per auth server via
    ``OPENID_CONNECT_AUTH_SERVERS[<server>]["LOGIN_QUERY_PARAM_ALLOWLIST"]``.
    Defaults to an empty set so unknown query params are dropped at the
    viewset boundary.
    """
    config = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", {})
    server_config = config.get(auth_server, {})
    return frozenset(
        _coerce_string_iterable(
            server_config.get("LOGIN_QUERY_PARAM_ALLOWLIST", ()),
            "LOGIN_QUERY_PARAM_ALLOWLIST",
            auth_server,
        )
    )


def get_logout_query_param_allowlist(auth_server: str) -> frozenset[str]:
    """
    Return the set of query parameter names that the logout view is allowed to
    forward to the configured end-session endpoint for ``auth_server``.

    Configured per auth server via
    ``OPENID_CONNECT_AUTH_SERVERS[<server>]["LOGOUT_QUERY_PARAM_ALLOWLIST"]``.
    Defaults to an empty set so unknown query params are dropped at the
    viewset boundary — matches the ``LOGIN_QUERY_PARAM_ALLOWLIST`` shape.
    """
    config = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", {})
    server_config = config.get(auth_server, {})
    return frozenset(
        _coerce_string_iterable(
            server_config.get("LOGOUT_QUERY_PARAM_ALLOWLIST", ()),
            "LOGOUT_QUERY_PARAM_ALLOWLIST",
            auth_server,
        )
    )


def is_safe_login_redirect(
    url: Optional[str], auth_server: str, request: HttpRequest
) -> bool:
    """
    Whether ``url`` is safe to use as a post-authentication redirect target.

    Path-only URLs are always accepted. Absolute URLs must point at the
    request's own host or one of the hostnames listed in
    ``OPENID_CONNECT_AUTH_SERVERS[<server>]["LOGIN_REDIRECT_ALLOWED_HOSTS"]``.
    The default empty allowlist + the request host gives same-origin
    deployments zero-config safety; cross-origin SPAs opt in by listing
    their host explicitly.

    Wraps Django's ``url_has_allowed_host_and_scheme`` so disallowed
    schemes (``javascript:``, ``data:`` …) and protocol-relative
    ``//attacker`` URLs are rejected.
    """
    if not url:
        return False
    config = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", {})
    server_config = config.get(auth_server, {})
    allowed_hosts = set(
        _coerce_string_iterable(
            server_config.get("LOGIN_REDIRECT_ALLOWED_HOSTS", ()),
            "LOGIN_REDIRECT_ALLOWED_HOSTS",
            auth_server,
        )
    )
    allowed_hosts.add(request.get_host())
    return url_has_allowed_host_and_scheme(
        url,
        allowed_hosts=allowed_hosts,
        require_https=request.is_secure(),
    )
