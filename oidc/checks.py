"""
System checks for the oidc app
"""

from collections.abc import Mapping
from typing import Optional, Tuple

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache.backends.dummy import DummyCache
from django.core.cache.backends.filebased import FileBasedCache
from django.core.cache.backends.locmem import LocMemCache
from django.core.checks import Error, Warning
from django.core.exceptions import ImproperlyConfigured
from django.utils.module_loading import import_string

from oidc import settings as default_settings
from oidc.error_reports import (
    CallbackExceptionReporter,
    CallbackExceptionReporterFilter,
)
from oidc.stepup import (
    DEFAULT_AUTH_TIME_SKEW_SECONDS,
    DEFAULT_MAX_AUTH_AGE_SECONDS,
    TIME_SETTING_LIMIT_SECONDS,
    is_http_url,
    origin_of,
    parse_levels,
    seconds_setting,
    state_ttl_problem,
    subject_binding,
)
from oidc.stepup_grants import MAX_GRANT_TTL
from oidc.stepup_redirect import redirect_uri_problem
from oidc.stepup_rules import (
    endpoint_query_problem,
    pkce_length_problem,
    prompt_problem,
    text_problem,
)
from oidc.utils import parse_seconds, str_to_bool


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
        for name, server in _auth_servers().items()
        if isinstance(server, Mapping) and server.get("REQUEST_MODE") == "query"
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
            f"{', '.join(offenders)}. The identity provider can answer from "
            "the existing session with no prompt. That token has the "
            "auth_time of the earlier sign-in, so step-up refuses it with "
            "auth_time_stale. A user who signed in within MAX_AGE then cannot "
            "step up. With REQUIRE_AUTH_TIME False, a token with no auth_time "
            "passes with no new factor.",
            hint="Set STEP_UP['MAX_AGE'] = 0 on these auth servers.",
            id="oidc.W001",
        )
    ]


def check_step_up_accepts_no_auth_time(app_configs=None, **kwargs):
    """``REQUIRE_AUTH_TIME: False`` accepts a token with no ``auth_time``.
    The browser can change ``max_age`` and ``prompt`` in the request, so only
    the provider's policy can force a new sign-in. A deployment whose
    provider policy does that can silence this."""
    offenders = sorted(
        name
        for name, block in _step_up_blocks().items()
        if isinstance(block, Mapping) and block.get("REQUIRE_AUTH_TIME") is False
    )
    if not offenders:
        return []
    return [
        Warning(
            "Step-up accepts a token with no auth_time, for: "
            f"{', '.join(offenders)}. For such a token, step-up cannot show "
            "that the user signed in again.",
            hint=(
                "The browser can change max_age and prompt in the request. "
                "Freshness then depends only on the policy of the provider. "
                "That policy must force a new sign-in with the factor at each "
                "step-up. If it does, silence oidc.W009. Else make the provider "
                "send auth_time and remove the opt-out."
            ),
            id="oidc.W009",
        )
    ]


def check_step_up_grants_use_a_shared_cache(app_configs=None, **kwargs):
    """A local-memory cache is per-process, and a file-based cache is per
    host, so a step-up grant or state created on one worker can be unknown
    to the next."""
    if not _step_up_blocks():
        return []
    if not _default_cache_is((LocMemCache, FileBasedCache)):
        return []
    return [
        Warning(
            "Step-up is configured but CACHES['default'] is a local-memory "
            "or file-based backend, which is not shared across processes "
            "or hosts.",
            hint=(
                "Use a shared cache (Redis, Memcached or the database cache) "
                "for CACHES['default']."
            ),
            id="oidc.W002",
        )
    ]


def check_step_up_popup_origin_is_set(app_configs=None, **kwargs):
    """Without an origin, each popup callback answers with a server error.
    ``complete_step_up`` does not read the origin, and a view can set
    ``step_up_popup_origin``, so this is a warning."""
    if not _step_up_blocks() or getattr(settings, "STEP_UP_POPUP_ORIGIN", None):
        return []
    return [
        Warning(
            "Step-up is configured but STEP_UP_POPUP_ORIGIN is not set.",
            hint=(
                "Set STEP_UP_POPUP_ORIGIN to the origin of the window that "
                "opens the step-up popup, such as https://app.example. Only "
                "step_up_popup_callback and step_up_popup_response read it. If "
                "no step-up view uses them, or each one sets "
                "step_up_popup_origin, silence oidc.W004."
            ),
            id="oidc.W004",
        )
    ]


def _subject_binding(block) -> Optional[Tuple[str, str]]:
    """``(claim, field)``, or None for a binding that oidc.E003 reports."""
    if text_problem(block, "SUBJECT_CLAIM", optional=True) or text_problem(
        block, "SUBJECT_FIELD", optional=True
    ):
        return None
    claim, field = subject_binding(block)
    if not isinstance(claim, str) or not isinstance(field, str) or not field:
        return None
    return claim, field


def _missing_user_field(block, user_model) -> Optional[str]:
    binding = _subject_binding(block) if isinstance(block, Mapping) else None
    if binding and not hasattr(user_model, binding[1]):
        return binding[1]
    return None


def check_step_up_subject_field_exists(app_configs=None, **kwargs):
    """A user field that does not exist fails every step-up after the user
    proves a factor. An override of ``expected_subject`` can read another
    value, so this is a warning."""
    blocks = _step_up_blocks()
    if not blocks:
        return []
    user_model = get_user_model()
    missing = {
        name: _missing_user_field(block, user_model)
        for name, block in sorted(blocks.items())
    }
    offenders = [f"{name} ({field!r})" for name, field in missing.items() if field]
    if not offenders:
        return []
    return [
        Warning(
            "Step-up compares a field that the user model does not have, for: "
            f"{', '.join(offenders)}. Every step-up then fails after the user "
            "proves a factor.",
            hint=(
                "Set STEP_UP['SUBJECT_FIELD'] to a field of the user model. If "
                "expected_subject reads another value, silence oidc.W005."
            ),
            id="oidc.W005",
        )
    ]


def _binds_a_username(block, user_model) -> Optional[str]:
    """``claim -> field`` for a binding to a username, or None."""
    binding = _subject_binding(block) if isinstance(block, Mapping) else None
    if not binding:
        return None
    claim, field = binding
    username_field = getattr(user_model, "USERNAME_FIELD", "username")
    # oidc.W006 covers an email binding.
    not_sub_or_email = claim not in ("sub", "email", "emails")
    by_username_field = field == username_field and not_sub_or_email
    if claim == "preferred_username" or by_username_field:
        return f"{claim!r} -> {field!r}"
    return None


def check_step_up_subject_is_not_a_username(app_configs=None, **kwargs):
    """Login can give a user an app username that differs from the
    provider's value, for example after a clash or from the username form.
    A provider can also let users choose or change their username."""
    blocks = _step_up_blocks()
    if not blocks:
        return []
    user_model = get_user_model()
    bindings = {
        name: _binds_a_username(block, user_model)
        for name, block in sorted(blocks.items())
    }
    offenders = [f"{name} ({binding})" for name, binding in bindings.items() if binding]
    if not offenders:
        return []
    return [
        Warning(
            "Step-up identifies the user by a username, for: "
            f"{', '.join(offenders)}. Another provider account can hold the "
            "same value and pass step-up with its own factor.",
            hint=(
                "Bind a claim that the provider assigns, that is unique, and "
                "that users cannot change, such as sub or a verified email. "
                "Silence oidc.W007 only when the provider gives these "
                "guarantees for this claim."
            ),
            id="oidc.W007",
        )
    ]


_ERROR_REPORT_CLASSES = {
    "DEFAULT_EXCEPTION_REPORTER": CallbackExceptionReporter,
    "DEFAULT_EXCEPTION_REPORTER_FILTER": CallbackExceptionReporterFilter,
}


def _names_a_subclass(setting: str, required: type) -> bool:
    try:
        return issubclass(import_string(getattr(settings, setting)), required)
    except Exception:  # pylint: disable=broad-exception-caught
        # Such a setting also fails each report. A warning lets the other
        # checks run.
        return False


def check_step_up_error_reports_hide_the_callback(app_configs=None, **kwargs):
    """A step-up callback gets the code and the state in its query, and
    Django's reporter and filter show the query in each error report. A
    deployment that sends no report to a person can silence this."""
    if not _step_up_blocks():
        return []
    unset = [
        setting
        for setting, required in _ERROR_REPORT_CLASSES.items()
        if not _names_a_subclass(setting, required)
    ]
    if not unset:
        return []
    return [
        Warning(
            "Error reports can show the code and the state of a step-up "
            "callback. These settings do not name a class from "
            f"oidc.error_reports: {', '.join(unset)}.",
            hint=(
                "Set DEFAULT_EXCEPTION_REPORTER to "
                "oidc.error_reports.CallbackExceptionReporter and "
                "DEFAULT_EXCEPTION_REPORTER_FILTER to "
                "oidc.error_reports.CallbackExceptionReporterFilter, or to "
                "subclasses of them. If no error report goes to a person, "
                "silence oidc.W008."
            ),
            id="oidc.W008",
        )
    ]


def _server_requires_email_verified(server) -> bool:
    """Whether the server's settings refuse every token that does not mark
    the address verified, as ``verify_email_verified`` applies them after
    the opt-out. CHECK_EMAIL_VERIFIED alone passes a token with no
    ``email_verified`` claim."""
    defaults = default_settings.OPENID_CONNECT_AUTH_SERVERS["default"]
    try:
        _check, require = (
            str_to_bool(server.get(key, defaults[key]))
            for key in ("CHECK_EMAIL_VERIFIED", "REQUIRE_VERIFIED_EMAIL")
        )
    except ImproperlyConfigured:
        # OpenIDClient refuses this value, so no step-up completes.
        return True
    return bool(require)


def _verifies_no_email(block, server) -> bool:
    if (
        not isinstance(block, Mapping)
        or block.get("REQUIRE_VERIFIED_EMAIL") is not False
    ):
        return False
    binding = _subject_binding(block)
    if not binding or binding[0] not in ("email", "emails"):
        return False
    return not _server_requires_email_verified(server)


def check_step_up_email_is_verified(app_configs=None, **kwargs):
    """With the opt-out and the server defaults, no check covers the address.
    An identity that holds the user's address unverified then passes step-up
    with its own factor. Only the server's REQUIRE_VERIFIED_EMAIL makes step-up
    verify the address that matched."""
    servers = _auth_servers()
    offenders = sorted(
        name
        for name, block in _step_up_blocks().items()
        if _verifies_no_email(block, servers[name])
    )
    if not offenders:
        return []
    return [
        Warning(
            "Step-up does not check that the address is verified, for: "
            f"{', '.join(offenders)}. STEP_UP['REQUIRE_VERIFIED_EMAIL'] is "
            "False, and the server does not require email_verified. An "
            "unverified address at the provider then passes step-up.",
            hint=(
                "Remove the opt-out, or set REQUIRE_VERIFIED_EMAIL to True on "
                "a server whose provider sends email_verified. "
                "CHECK_EMAIL_VERIFIED alone passes a token with no "
                "email_verified claim. email_verified covers only the email "
                "claim, so step-up then refuses a match in the emails list "
                "unless it is the email claim. Silence oidc.W006 only when "
                "the provider proves address ownership in a different way."
            ),
            id="oidc.W006",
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
    state_ttl = state_ttl_problem(block)
    if state_ttl:
        problems.append(state_ttl)
    return problems


def _authorization_endpoint_problem(server):
    """The popup would resolve a relative URL against the application."""
    endpoint = server.get("AUTHORIZATION_ENDPOINT")
    if is_http_url(endpoint):
        return endpoint_query_problem(endpoint)
    return (
        "AUTHORIZATION_ENDPOINT must be an absolute http or https URL with a "
        "valid host, no credentials and no space at either end"
    )


def _token_endpoint_problem(server):
    """Step-up always uses the code flow, whatever login's RESPONSE_TYPE is."""
    if is_http_url(server.get("TOKEN_ENDPOINT")):
        return None
    return (
        "TOKEN_ENDPOINT must be an absolute http or https URL with a valid "
        "host, no credentials and no space at either end, because step-up uses "
        "the code flow"
    )


def _jwks_endpoint_problem(server):
    """The callback verifies the ID token with keys from this URL."""
    if is_http_url(server.get("JWKS_ENDPOINT")):
        return None
    return (
        "JWKS_ENDPOINT must be an absolute http or https URL with a valid "
        "host, no credentials and no space at either end, because step-up "
        "verifies the ID token with its keys"
    )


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
        redirect_uri_problem(block, server),
        _authorization_endpoint_problem(server),
        _token_endpoint_problem(server),
        _jwks_endpoint_problem(server),
        pkce_length_problem(server),
        text_problem(block, "CLAIM"),
        text_problem(block, "SUBJECT_CLAIM", optional=True),
        text_problem(block, "SUBJECT_FIELD", optional=True),
        prompt_problem(block),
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
