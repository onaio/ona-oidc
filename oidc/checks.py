"""
System checks for the oidc app
"""

from collections.abc import Mapping
from urllib.parse import urlsplit

from django.conf import settings
from django.core.checks import Error, Warning

from oidc.stepup import parse_levels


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

    :mod:`oidc.stepup` explains why only ``max_age=0`` forces a fresh factor.
    ``redeem_step_up`` catches a replayed session only when the provider
    returns ``auth_time``.
    """
    offenders = sorted(
        name
        for name, block in _step_up_blocks().items()
        if isinstance(block, Mapping) and block.get("MAX_AGE", 0)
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
    caches = getattr(settings, "CACHES", {}) or {}
    backend = caches.get("default", {}).get("BACKEND", "")
    if "locmem" not in backend.lower():
        return []
    return [
        Warning(
            "Step-up is configured but CACHES['default'] is a local-memory "
            "backend, which is not shared across processes.",
            hint="Use a shared cache (Redis or Memcached) for CACHES['default'].",
            id="oidc.W002",
        )
    ]


def _is_positive_int(value) -> bool:
    if isinstance(value, bool):
        return False
    try:
        return int(value) > 0
    except (TypeError, ValueError, OverflowError):
        return False


def _satisfied_by_problem(value):
    try:
        parse_levels(value)
    except ValueError as error:
        return f"STEP_UP['SATISFIED_BY'] {error}"
    return None


def _text_problem(block, key: str, optional: bool = False):
    value = block.get(key)
    if optional and value is None:
        return None
    if not value:
        return f"STEP_UP[{key!r}] is unset"
    if not isinstance(value, str):
        return f"STEP_UP[{key!r}] must be a string"
    return None


def _bool_problem(block, key: str):
    if key in block and not isinstance(block[key], bool):
        return f"STEP_UP[{key!r}] must be True or False"
    return None


def _skew_problem(block):
    skew = block.get("AUTH_TIME_SKEW_SECONDS", 0)
    if isinstance(skew, bool) or not isinstance(skew, int) or skew < 0:
        return "STEP_UP['AUTH_TIME_SKEW_SECONDS'] must be an int of 0 or more"
    return None


def _comparable_uri(uri: str) -> tuple:
    parts = urlsplit(uri.strip())
    return (
        parts.scheme.lower(),
        parts.netloc.lower(),
        parts.path.rstrip("/"),
        parts.query,
    )


def _redirect_uri_problem(block, server):
    """The step-up callback must be its own absolute URL.

    The login callback cannot redeem a step-up state, so a step-up sent there
    fails after the user proves a factor.
    """
    uri = block.get("REDIRECT_URI")
    if not isinstance(uri, str) or not uri.strip():
        return "STEP_UP['REDIRECT_URI'] must be a URL"
    scheme, netloc, _path, _query = _comparable_uri(uri)
    if scheme not in ("http", "https") or not netloc:
        return "STEP_UP['REDIRECT_URI'] must be an absolute http or https URL"
    login_uri = server.get("REDIRECT_URI")
    if isinstance(login_uri, str) and _comparable_uri(login_uri) == _comparable_uri(
        uri
    ):
        return "STEP_UP['REDIRECT_URI'] must not be the login REDIRECT_URI"
    return None


def _cache_problems() -> list:
    """With ``default_noreply``, pymemcache reports success for an ``add`` or a
    ``delete`` without waiting for the server. Two requests could then both
    spend one grant or redeem one state."""
    caches = getattr(settings, "CACHES", {}) or {}
    options = caches.get("default", {}).get("OPTIONS") or {}
    if isinstance(options, Mapping) and options.get("default_noreply"):
        return ["CACHES['default'] must not set OPTIONS['default_noreply']"]
    return []


def _step_up_problems(block, server) -> list:
    if not isinstance(block, Mapping):
        return ["STEP_UP must be a dict"]
    max_age = block.get("MAX_AGE") or 0
    problems = [
        _redirect_uri_problem(block, server),
        _text_problem(block, "CLAIM"),
        _text_problem(block, "SUBJECT_CLAIM", optional=True),
        _text_problem(block, "SUBJECT_FIELD", optional=True),
        _satisfied_by_problem(block.get("SATISFIED_BY")),
        (
            "STEP_UP['MAX_AUTH_AGE_SECONDS'] must be a positive int"
            if "MAX_AUTH_AGE_SECONDS" in block
            and not (
                isinstance(block["MAX_AUTH_AGE_SECONDS"], int)
                and _is_positive_int(block["MAX_AUTH_AGE_SECONDS"])
            )
            else None
        ),
        (
            "STEP_UP['MAX_AGE'] must be an int of 0 or more"
            if isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0
            else None
        ),
        _bool_problem(block, "REQUIRE_AUTH_TIME"),
        _bool_problem(block, "REQUIRE_VERIFIED_EMAIL"),
        _skew_problem(block),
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
    if hasattr(settings, "STEP_UP_GRANT_TTL") and not _is_positive_int(
        settings.STEP_UP_GRANT_TTL
    ):
        problems.append("STEP_UP_GRANT_TTL must be a positive int")
    if _step_up_blocks():
        problems.extend(_cache_problems())
    return [
        Error(f"Step-up is misconfigured: {problem}.", id="oidc.E003")
        for problem in problems
    ]
