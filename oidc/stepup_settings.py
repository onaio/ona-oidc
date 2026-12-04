"""Every rule for the settings of a step-up server, in one list.

The ``oidc.E003`` system check reports each problem. Before it stores a
state, :func:`oidc.stepup.build_step_up_url` refuses the first problem. A
server such as gunicorn runs no system checks, so the builder is the only
guard at run time.
"""

from collections.abc import Mapping
from typing import Any, List, Optional

from django.conf import settings
from django.core.cache.backends.dummy import DummyCache
from django.utils.module_loading import import_string

from oidc import settings as default_settings
from oidc.client import OpenIDClient
from oidc.stepup_grants import MAX_GRANT_TTL
from oidc.stepup_redirect import redirect_uri_problem
from oidc.stepup_rules import (
    CLIENT_SETTING_ERRORS,
    DEFAULT_AUTH_TIME_SKEW_SECONDS,
    DEFAULT_MAX_AUTH_AGE_SECONDS,
    TIME_SETTING_LIMIT_SECONDS,
    client_problems,
    endpoint_query_problem,
    is_http_url,
    is_text,
    is_word,
    issuer_problem,
    origin_of,
    parse_levels,
    pkce_length_problem,
    prompt_problem,
    requested_level_problem,
    seconds_setting,
    state_ttl_problem,
    text_problem,
)
from oidc.stepup_subject import claim_map_problem, subject_binding
from oidc.utils import parse_seconds

_DEFAULT_SERVER = default_settings.OPENID_CONNECT_AUTH_SERVERS["default"]


def server_settings(auth_server: Any) -> Mapping:
    """The settings of ``auth_server``, or ``{}`` when there are none."""
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", None)
    if not isinstance(servers, Mapping):
        return {}
    try:
        server = servers.get(auth_server)
    except TypeError:
        # A name that cannot be a dict key, such as a list.
        return {}
    return server if isinstance(server, Mapping) else {}


def default_cache_is(backend_class) -> bool:
    """Whether ``CACHES['default']`` is a ``backend_class``."""
    caches = getattr(settings, "CACHES", {}) or {}
    path = caches.get("default", {}).get("BACKEND", "")
    try:
        return issubclass(import_string(path), backend_class)
    except (ImportError, TypeError):
        return False


def step_up_problems(auth_server: Any) -> List[str]:
    """Each problem that stops a step-up with ``auth_server``, as text."""
    return server_problems(auth_server) + deployment_problems()


def server_problems(auth_server: Any) -> List[str]:
    """The problems with the settings of one server."""
    server = server_settings(auth_server)
    block = server.get("STEP_UP")
    if not block:
        return ["there is no STEP_UP block"]
    if not isinstance(block, Mapping):
        return ["STEP_UP must be a dict"]
    problems = [
        redirect_uri_problem(block, server),
        _authorization_endpoint_problem(server),
        _token_endpoint_problem(server),
        _jwks_endpoint_problem(server),
        issuer_problem(server),
        pkce_length_problem(server),
        *client_problems(server, _DEFAULT_SERVER["SCOPE"]),
        text_problem(block, "CLAIM"),
        text_problem(block, "SUBJECT_CLAIM", optional=True),
        text_problem(block, "SUBJECT_FIELD", optional=True),
        _binding_problem(block),
        prompt_problem(block),
        _satisfied_by_problem(block.get("SATISFIED_BY")),
        _requested_level_problem(server, block),
        *_seconds_problems(block),
        _bool_problem(block, "REQUIRE_AUTH_TIME"),
        _bool_problem(block, "REQUIRE_VERIFIED_EMAIL"),
    ]
    # The client reads the PKCE length with int(), so that problem is
    # reported once.
    if not pkce_length_problem(server):
        problems.append(_client_problem(auth_server))
    return [problem for problem in problems if problem]


def deployment_problems() -> List[str]:
    """The problems with the settings that all step-up servers share."""
    problems: List[Optional[str]] = []
    popup_origin = getattr(settings, "STEP_UP_POPUP_ORIGIN", None)
    if popup_origin and origin_of(popup_origin) is None:
        problems.append(
            "STEP_UP_POPUP_ORIGIN must be an http or https URL with a valid "
            "host, no credentials and no space or hidden character, such as "
            "https://app.example. Only its origin is used"
        )
    # None and "" select the default, as grant_ttl() reads them.
    configured_ttl = getattr(settings, "STEP_UP_GRANT_TTL", None)
    if configured_ttl not in (None, "") and (
        parse_seconds(configured_ttl, MAX_GRANT_TTL) is None
    ):
        problems.append(
            f"STEP_UP_GRANT_TTL must be whole seconds from 1 to {MAX_GRANT_TTL}"
        )
    problems.extend(_cache_problems())
    problems.append(claim_map_problem())
    problems.append(_server_name_problem())
    return [problem for problem in problems if problem]


def _server_name_problem() -> Optional[str]:
    """The state stores the server name, and the callback refuses a state
    whose name is not text with ``state_unknown``. A blank name means that
    no server is found."""
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", None)
    if not isinstance(servers, Mapping):
        return None
    bad = [
        name
        for name, server in servers.items()
        if isinstance(server, Mapping)
        and server.get("STEP_UP")
        and not (is_text(name) and name.strip())
    ]
    if not bad:
        return None
    return (
        "each auth server with a STEP_UP block must have a name that is text, "
        f"not {', '.join(repr(name) for name in bad)}"
    )


def _client_problem(auth_server: Any) -> Optional[str]:
    """The code exchange uses an ``OpenIDClient``, which reads the login
    settings of the server too."""
    try:
        OpenIDClient(auth_server)
    except CLIENT_SETTING_ERRORS as error:
        return (
            "OpenIDClient cannot read the settings of this server "
            f"({type(error).__name__}: {error})"
        )
    return None


def _binding_problem(block) -> Optional[str]:
    """``expected_subject`` reads the user field with ``getattr``, which
    raises for a field that is not text. A blank claim or field names
    nobody."""
    if text_problem(block, "SUBJECT_CLAIM", optional=True) or text_problem(
        block, "SUBJECT_FIELD", optional=True
    ):
        return None
    claim, field = subject_binding(block)
    if is_word(claim) and is_word(field):
        return None
    return (
        "the subject claim and user field must be text with no space or hidden "
        f"character, but STEP_UP and MAP_CLAIM_TO_MODEL give {claim!r} and "
        f"{field!r}"
    )


def _authorization_endpoint_problem(server) -> Optional[str]:
    """The popup would resolve a relative URL against the application."""
    endpoint = server.get("AUTHORIZATION_ENDPOINT")
    if is_http_url(endpoint):
        return endpoint_query_problem(endpoint)
    return (
        "AUTHORIZATION_ENDPOINT must be an absolute http or https URL with a "
        "valid host, no credentials and no space or hidden character"
    )


def _token_endpoint_problem(server) -> Optional[str]:
    """Step-up always uses the code flow, whatever login's RESPONSE_TYPE is."""
    if is_http_url(server.get("TOKEN_ENDPOINT")):
        return None
    return (
        "TOKEN_ENDPOINT must be an absolute http or https URL with a valid "
        "host, no credentials and no space or hidden character, because "
        "step-up uses the code flow"
    )


def _jwks_endpoint_problem(server) -> Optional[str]:
    """The callback verifies the ID token with keys from this URL."""
    if is_http_url(server.get("JWKS_ENDPOINT")):
        return None
    return (
        "JWKS_ENDPOINT must be an absolute http or https URL with a valid "
        "host, no credentials and no space or hidden character, because "
        "step-up verifies the ID token with its keys"
    )


def _satisfied_by_problem(value) -> Optional[str]:
    """Without valid levels the callback refuses every token."""
    try:
        parse_levels(value)
    except ValueError as error:
        return f"STEP_UP['SATISFIED_BY'] {error}"
    return None


def _requested_level_problem(server, block) -> Optional[str]:
    """Compared only with a valid endpoint, ``CLAIM`` and ``SATISFIED_BY``,
    so one bad setting is one problem."""
    if (
        _authorization_endpoint_problem(server)
        or text_problem(block, "CLAIM")
        or _satisfied_by_problem(block.get("SATISFIED_BY"))
    ):
        return None
    return requested_level_problem(
        server["AUTHORIZATION_ENDPOINT"],
        block["CLAIM"],
        parse_levels(block["SATISFIED_BY"]),
    )


def _bool_problem(block, key: str) -> Optional[str]:
    """The run time compares with ``is False``, so the text "False" from
    the environment would act as True."""
    if key in block and not isinstance(block[key], bool):
        return f"STEP_UP[{key!r}] must be True or False"
    return None


def _seconds_problems(block) -> List[str]:
    """The run time reads each time setting with a safe default for a bad
    value, so a bad value changes the setting with no error."""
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
    state_ttl = state_ttl_problem(block)
    if state_ttl:
        problems.append(state_ttl)
    return problems


def _cache_problems() -> List[str]:
    """With ``default_noreply``, pymemcache reports success for an ``add`` or a
    ``delete`` without waiting for the server. Two requests could then both
    spend one grant or redeem one state. The dummy cache reports success and
    stores nothing, so every step-up fails after the user proves a factor.
    :func:`oidc.utils.add_to_cache` trusts a confirmed write, so this rule is
    the guard for both."""
    caches = getattr(settings, "CACHES", {}) or {}
    options = caches.get("default", {}).get("OPTIONS") or {}
    problems = []
    if isinstance(options, Mapping) and options.get("default_noreply"):
        problems.append("CACHES['default'] must not set OPTIONS['default_noreply']")
    if default_cache_is(DummyCache):
        problems.append("CACHES['default'] must store entries, not be a DummyCache")
    return problems
