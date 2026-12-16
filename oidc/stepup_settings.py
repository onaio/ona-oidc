"""Every rule for the settings of a step-up server, in one list.

A system check can report each problem. Code that starts a step-up flow
must refuse the first problem before it stores a state, because a server
such as gunicorn runs no system checks.
"""

import ipaddress
from collections.abc import Mapping
from typing import Any, List, Optional
from urllib.parse import urlsplit

from django.conf import settings

from oidc import settings as default_settings
from oidc.client import OpenIDClient
from oidc.stepup_grants import MAX_GRANT_TTL
from oidc.stepup_redirect import redirect_uri_problem
from oidc.stepup_rules import (
    CLIENT_SETTING_ERRORS,
    DEFAULT_AUTH_TIME_SKEW_SECONDS,
    DEFAULT_MAX_AGE_SECONDS,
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
from oidc.utils import cache_problems, parse_bounded_int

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


def step_up_problems(auth_server: Any) -> List[str]:
    """Each problem that stops a step-up with ``auth_server``, as text."""
    return server_problems(auth_server) + deployment_problems()


def server_problems(auth_server: Any) -> List[str]:
    """Each problem with the settings of one server, as text, in a fixed
    order. One bad setting gives one problem. The list is empty when the
    server can start a step-up."""
    server = server_settings(auth_server)
    block = server.get("STEP_UP")
    if not block:
        return ["there is no STEP_UP block"]
    if not isinstance(block, Mapping):
        return ["STEP_UP must be a dict"]
    problems = [
        _server_name_problem(auth_server),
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
        parse_bounded_int(configured_ttl, MAX_GRANT_TTL) is None
    ):
        problems.append(
            f"STEP_UP_GRANT_TTL must be whole seconds from 1 to {MAX_GRANT_TTL}"
        )
    problems.extend(cache_problems())
    problems.append(claim_map_problem())
    return [problem for problem in problems if problem]


def _server_name_problem(auth_server: Any) -> Optional[str]:
    """The state stores the server name, and the callback refuses a state
    whose name is not text with ``state_unknown``. A blank name means that
    no server is found."""
    if is_text(auth_server) and auth_server.strip():
        return None
    return (
        "an auth server with a STEP_UP block must have a name that is text "
        f"and not blank, not {auth_server!r}"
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
    """A callback reads the user field with ``getattr``, which raises for
    a field that is not text. A blank claim or field names
    nobody."""
    if (
        text_problem(block, "SUBJECT_CLAIM", optional=True)
        or text_problem(block, "SUBJECT_FIELD", optional=True)
        or claim_map_problem()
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


def is_provider_url(value: Any) -> bool:
    """Whether ``value`` is a URL that step-up can send a request to or
    read keys from: an https URL that :func:`is_http_url` accepts, or an
    http one on a loopback host, such as a local test provider."""
    if not is_http_url(value):
        return False
    parts = urlsplit(value)
    return parts.scheme.lower() == "https" or is_loopback_host(parts.hostname)


_LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


def is_loopback_host(host: Any) -> bool:
    """Whether ``host`` is ``localhost``, an address in ``127.0.0.0/8``, or
    ``::1``. The networks are fixed here because ``is_loopback`` gives a
    different answer for an IPv4-mapped address on Python 3.11 and 3.12."""
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in _LOOPBACK_NETWORKS)


_PROVIDER_URL_RULE = (
    "must be an absolute https URL with a valid host, no credentials and no "
    "space or hidden character. http is allowed only on a loopback host, "
    "such as localhost"
)


def _authorization_endpoint_problem(server) -> Optional[str]:
    """The popup would resolve a relative URL against the application."""
    endpoint = server.get("AUTHORIZATION_ENDPOINT")
    if is_provider_url(endpoint):
        return endpoint_query_problem(endpoint)
    return f"AUTHORIZATION_ENDPOINT {_PROVIDER_URL_RULE}"


def _token_endpoint_problem(server) -> Optional[str]:
    """Step-up always uses the code flow, whatever login's RESPONSE_TYPE is.
    The request carries the code, the PKCE verifier and the client secret."""
    if is_provider_url(server.get("TOKEN_ENDPOINT")):
        return None
    return f"step-up uses the code flow, so TOKEN_ENDPOINT {_PROVIDER_URL_RULE}"


def _jwks_endpoint_problem(server) -> Optional[str]:
    """The callback verifies the ID token with keys from this URL."""
    if is_provider_url(server.get("JWKS_ENDPOINT")):
        return None
    return (
        "step-up verifies the ID token with its keys, so JWKS_ENDPOINT "
        f"{_PROVIDER_URL_RULE}"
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
    if seconds_setting(block, "MAX_AGE", DEFAULT_MAX_AGE_SECONDS, minimum=0) is None:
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
