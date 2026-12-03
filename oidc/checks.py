"""
System checks for the oidc app
"""

from collections.abc import Mapping
from urllib.parse import unquote, urlsplit

from django.conf import settings
from django.core.cache.backends.dummy import DummyCache
from django.core.cache.backends.locmem import LocMemCache
from django.core.checks import Error, Warning
from django.urls import Resolver404, resolve
from django.utils.module_loading import import_string

from oidc.stepup import (
    DEFAULT_AUTH_TIME_SKEW_SECONDS,
    DEFAULT_MAX_AUTH_AGE_SECONDS,
    TIME_SETTING_LIMIT_SECONDS,
    is_http_url,
    origin_of,
    parse_levels,
    seconds_setting,
)
from oidc.stepup_grants import MAX_GRANT_TTL
from oidc.utils import parse_seconds


def _auth_servers() -> Mapping:
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", None)
    return servers if isinstance(servers, Mapping) else {}


def _step_up_blocks() -> dict:
    """Each auth server's ``STEP_UP`` block, for the servers that set one."""
    return {
        name: server.get("STEP_UP")
        for name, server in _auth_servers().items()
        if isinstance(server, Mapping) and server.get("STEP_UP")
    }


def check_request_mode(app_configs, **kwargs):
    """Warn for each auth server that sends credentials in the token URL"""
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", None)
    if not isinstance(servers, Mapping):
        return []
    return [
        Warning(
            f"Auth server {name!r} sends client credentials in the token "
            "request URL (REQUEST_MODE 'query').",
            hint=(
                "Proxy and provider access logs keep URLs. Set REQUEST_MODE to "
                "'form_post' unless the provider only accepts query parameters."
            ),
            id="oidc.W003",
        )
        for name, server in servers.items()
        if server.get("REQUEST_MODE") == "query"
    ]


def check_step_up_demands_fresh_authentication(app_configs=None, **kwargs):
    """A non-zero ``STEP_UP["MAX_AGE"]`` lets the provider skip the prompt.

    :mod:`oidc.stepup` explains why only ``max_age=0`` asks for a new sign-in.
    ``redeem_step_up`` catches a replayed session only when the provider
    returns ``auth_time``.
    """
    offenders = sorted(
        name
        for name, block in _step_up_blocks().items()
        if isinstance(block, Mapping)
        and (seconds_setting(block, "MAX_AGE", 0, minimum=0) or 0) > 0
    )
    if not offenders:
        return []
    return [
        Warning(
            "Step-up does not force a fresh authentication for: "
            f"{', '.join(offenders)}. The identity provider may satisfy the "
            "request from the existing session and prompt for nothing, while "
            "still returning the assurance claim.",
            hint="Set STEP_UP['MAX_AGE'] = 0 on these auth servers.",
            id="oidc.W001",
        )
    ]


def check_step_up_grants_use_a_shared_cache(app_configs=None, **kwargs):
    """A local-memory cache is per-process, so a step-up grant or state
    created on one worker is unknown to the next."""
    if not _step_up_blocks():
        return []
    if not _default_cache_is(LocMemCache):
        return []
    return [
        Warning(
            "Step-up is configured but CACHES['default'] is a local-memory "
            "backend, which is not shared across processes.",
            hint="Use a shared cache (Redis or Memcached) for CACHES['default'].",
            id="oidc.W002",
        )
    ]


def _default_cache_is(backend_class) -> bool:
    caches = getattr(settings, "CACHES", {}) or {}
    path = caches.get("default", {}).get("BACKEND", "")
    try:
        return issubclass(import_string(path), backend_class)
    except (ImportError, TypeError):
        return False


def _satisfied_by_problem(value):
    try:
        parse_levels(value)
    except ValueError as error:
        return f"STEP_UP['SATISFIED_BY'] {error}"
    return None


def _text_problem(block, key: str, optional: bool = False):
    """Claim names are compared exactly, so padding makes them never match."""
    value = block.get(key)
    if optional and value is None:
        return None
    if value is not None and not isinstance(value, str):
        return f"STEP_UP[{key!r}] must be a string"
    if not value:
        return f"STEP_UP[{key!r}] is unset"
    if not value.strip() or value != value.strip():
        return f"STEP_UP[{key!r}] must be text with no space at either end"
    return None


def _bool_problem(block, key: str):
    if key in block and not isinstance(block[key], bool):
        return f"STEP_UP[{key!r}] must be True or False"
    return None


def _seconds_problems(block) -> list:
    """Each time setting as the run time reads it. A bad value there falls
    back to a safe default, so only this check reports it."""
    limit = TIME_SETTING_LIMIT_SECONDS
    problems = []
    max_auth_age = seconds_setting(
        block, "MAX_AUTH_AGE_SECONDS", DEFAULT_MAX_AUTH_AGE_SECONDS
    )
    if max_auth_age is None:
        problems.append(
            f"STEP_UP['MAX_AUTH_AGE_SECONDS'] must be whole seconds from 1 to {limit}"
        )
    if seconds_setting(block, "MAX_AGE", 0, minimum=0) is None:
        problems.append(f"STEP_UP['MAX_AGE'] must be whole seconds from 0 to {limit}")
    skew = seconds_setting(
        block, "AUTH_TIME_SKEW_SECONDS", DEFAULT_AUTH_TIME_SKEW_SECONDS, minimum=0
    )
    # Compared only with a valid age limit, so one bad setting is one error.
    if skew is None or (max_auth_age is not None and skew >= max_auth_age):
        problems.append(
            "STEP_UP['AUTH_TIME_SKEW_SECONDS'] must be whole seconds from 0 to "
            "less than MAX_AUTH_AGE_SECONDS"
        )
    return problems


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _comparable_uri(uri: str) -> tuple:
    """``(scheme, host, port, path)``.

    :raises ValueError: when ``uri`` cannot be parsed, for example for an
        unclosed IPv6 bracket or a port out of range.
    """
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    port = parts.port or _DEFAULT_PORTS.get(scheme)
    return scheme, (parts.hostname or ""), port, parts.path or "/"


def _routes_to_login_callback(path: str) -> bool:
    """Whether this project sends ``path`` to the login callback.

    The login route has no end anchor, so it also serves longer paths, such
    as ``callback/step-up`` or ``callbackfoo``. A query does not change the
    route.
    """
    path = unquote(path) or "/"
    # Only FORCE_SCRIPT_NAME is known when a management command runs. A
    # prefix that the server sends as SCRIPT_NAME is not seen here.
    prefix = getattr(settings, "FORCE_SCRIPT_NAME", None) or "/"
    if not prefix.endswith("/"):
        prefix += "/"
    if prefix != "/" and path.startswith(prefix):
        path = "/" + path[len(prefix) :]
    try:
        match = resolve(path)
    except Resolver404:
        return False
    return match.url_name == "openid_connect_callback"


def _redirect_uri_problem(block, server):
    """The step-up callback must be its own absolute URL.

    The login callback cannot redeem a step-up state, so a step-up sent there
    fails after the user proves a factor.
    """
    uri = block.get("REDIRECT_URI")
    if not isinstance(uri, str) or not uri.strip():
        return "STEP_UP['REDIRECT_URI'] must be a URL"
    if uri != uri.strip():
        return "STEP_UP['REDIRECT_URI'] must have no space at either end"
    # RFC 6749 section 3.1.2 forbids a fragment, even an empty one.
    if "#" in uri:
        return "STEP_UP['REDIRECT_URI'] must have no fragment"
    try:
        scheme, host, _port, path = target = _comparable_uri(uri)
    except ValueError:
        return "STEP_UP['REDIRECT_URI'] is not a valid URL"
    if scheme not in _DEFAULT_PORTS or not host:
        return "STEP_UP['REDIRECT_URI'] must be an absolute http or https URL"
    if _is_uri(server.get("REDIRECT_URI"), target) or _routes_to_login_callback(path):
        return "STEP_UP['REDIRECT_URI'] must not go to the login callback"
    return None


def _authorization_endpoint_problem(server):
    """The popup would resolve a relative URL against the application."""
    if is_http_url(server.get("AUTHORIZATION_ENDPOINT")):
        return None
    return "AUTHORIZATION_ENDPOINT must be an absolute http or https URL"


def _token_endpoint_problem(server):
    """Step-up always uses the code flow, whatever login's RESPONSE_TYPE is."""
    if is_http_url(server.get("TOKEN_ENDPOINT")):
        return None
    return (
        "TOKEN_ENDPOINT must be an absolute http or https URL, because step-up "
        "uses the code flow"
    )


def _is_uri(candidate, target: tuple) -> bool:
    """Whether ``candidate`` is the URI ``target`` came from. A login URI that
    cannot be parsed is not the step-up one, and its own check reports it."""
    if not isinstance(candidate, str):
        return False
    try:
        return _comparable_uri(candidate.strip()) == target
    except ValueError:
        return False


def _prompt_problem(block):
    """``""`` means no prompt at run time, as ``None`` does."""
    if block.get("PROMPT") in (None, ""):
        return None
    return _text_problem(block, "PROMPT")


def _cache_problems() -> list:
    """With ``default_noreply``, pymemcache reports success for an ``add`` or a
    ``delete`` without waiting for the server. Two requests could then both
    spend one grant or redeem one state. The dummy cache stores nothing, so
    every step-up fails after the user proves a factor."""
    caches = getattr(settings, "CACHES", {}) or {}
    options = caches.get("default", {}).get("OPTIONS") or {}
    problems = []
    if isinstance(options, Mapping) and options.get("default_noreply"):
        problems.append("CACHES['default'] must not set OPTIONS['default_noreply']")
    if _default_cache_is(DummyCache):
        problems.append("CACHES['default'] must store entries, not be a DummyCache")
    return problems


def _step_up_problems(block, server) -> list:
    if not isinstance(block, Mapping):
        return ["STEP_UP must be a dict"]
    problems = [
        _redirect_uri_problem(block, server),
        _authorization_endpoint_problem(server),
        _token_endpoint_problem(server),
        _text_problem(block, "CLAIM"),
        _text_problem(block, "SUBJECT_CLAIM", optional=True),
        _text_problem(block, "SUBJECT_FIELD", optional=True),
        _prompt_problem(block),
        _satisfied_by_problem(block.get("SATISFIED_BY")),
        *_seconds_problems(block),
        _bool_problem(block, "REQUIRE_AUTH_TIME"),
        _bool_problem(block, "REQUIRE_VERIFIED_EMAIL"),
    ]
    return [problem for problem in problems if problem]


def check_step_up_configuration(app_configs=None, **kwargs):
    """Settings that would otherwise fail only after the user has proved a
    factor at the provider."""
    problems = [
        f"{name}: {problem}"
        for name, block in sorted(_step_up_blocks().items())
        for problem in _step_up_problems(block, _auth_servers()[name])
    ]
    popup_origin = getattr(settings, "STEP_UP_POPUP_ORIGIN", None)
    if _step_up_blocks() and popup_origin and origin_of(popup_origin) is None:
        problems.append(
            "STEP_UP_POPUP_ORIGIN must be an http or https origin, such as "
            "https://app.example"
        )
    # None and "" select the default, as grant_ttl() reads them.
    configured_ttl = getattr(settings, "STEP_UP_GRANT_TTL", None)
    if configured_ttl not in (None, "") and (
        parse_seconds(configured_ttl, MAX_GRANT_TTL) is None
    ):
        problems.append(
            f"STEP_UP_GRANT_TTL must be whole seconds from 1 to {MAX_GRANT_TTL}"
        )
    if _step_up_blocks():
        problems.extend(_cache_problems())
    return [
        Error(f"Step-up is misconfigured: {problem}.", id="oidc.E003")
        for problem in problems
    ]
