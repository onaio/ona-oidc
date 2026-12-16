"""
System checks for the oidc app
"""

import ipaddress
from collections.abc import Mapping
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.cache.backends.base import BaseCache
from django.core.cache.backends.db import DatabaseCache
from django.core.cache.backends.filebased import FileBasedCache
from django.core.cache.backends.locmem import LocMemCache
from django.core.checks import Error, Warning
from django.core.exceptions import ImproperlyConfigured
from django.db import router
from django.utils.module_loading import import_string

from oidc import settings as default_settings
from oidc.error_reports import (
    CallbackExceptionReporter,
    CallbackExceptionReporterFilter,
)
from oidc.stepup_rules import (
    DEFAULT_MAX_AGE_SECONDS,
    STEP_UP_KEYS,
    is_http_url,
    seconds_setting,
    text_problem,
)
from oidc.stepup_settings import deployment_problems, server_problems
from oidc.stepup_subject import (
    OPAQUE_CLAIMS,
    compares_an_address,
    is_email_field,
    subject_binding,
)
from oidc.utils import default_cache_is, str_to_bool


def _auth_servers() -> Mapping:
    """``OPENID_CONNECT_AUTH_SERVERS``, or ``{}`` when it is not a mapping."""
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", None)
    return servers if isinstance(servers, Mapping) else {}


def _step_up_blocks() -> dict:
    """Each auth server's ``STEP_UP`` block, for the servers that set one,
    in the order of the server names as text. A name can be an int, which
    cannot be sorted with text."""
    blocks = (
        (name, server.get("STEP_UP"))
        for name, server in _auth_servers().items()
        if isinstance(server, Mapping) and server.get("STEP_UP")
    )
    return dict(sorted(blocks, key=lambda item: str(item[0])))


def _names(names) -> str:
    """The server names as one line of text, for a warning."""
    return ", ".join(str(name) for name in names)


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
    offenders = [
        name
        for name, block in _step_up_blocks().items()
        if isinstance(block, Mapping)
        and (seconds_setting(block, "MAX_AGE", DEFAULT_MAX_AGE_SECONDS, minimum=0) or 0)
        > 0
    ]
    if not offenders:
        return []
    return [
        Warning(
            "Step-up does not force a fresh authentication for: "
            f"{_names(offenders)}. The identity provider can answer from "
            "the existing session with no prompt. Step-up refuses its "
            "auth_time with auth_time_stale if it is at or before the flow's "
            "start second minus AUTH_TIME_SKEW_SECONDS. A more recent session "
            "can pass the freshness checks. With REQUIRE_AUTH_TIME False, a "
            "token with no auth_time can also pass with no new factor. A "
            "token with an auth_time still gets every check.",
            hint="Set STEP_UP['MAX_AGE'] = 0 on these auth servers.",
            id="oidc.W001",
        )
    ]


def check_step_up_accepts_no_auth_time(app_configs=None, **kwargs):
    """``REQUIRE_AUTH_TIME: False`` accepts a token with a missing or null
    ``auth_time``. For a numeric ``auth_time``, it also removes the
    maximum-age check and the check for a time in the future. The browser
    can change ``max_age`` and ``prompt`` in the request, so only the
    provider's policy can force a new sign-in. A deployment whose provider
    policy does that can silence this."""
    offenders = [
        name
        for name, block in _step_up_blocks().items()
        if isinstance(block, Mapping) and block.get("REQUIRE_AUTH_TIME") is False
    ]
    if not offenders:
        return []
    return [
        Warning(
            "Step-up accepts a token with a missing or null auth_time, for: "
            f"{_names(offenders)}. For such a token, step-up cannot show "
            "that the user signed in again. For a numeric auth_time, step-up "
            "does not apply MAX_AUTH_AGE_SECONDS, and accepts a time more "
            "than 60 seconds in the future. It still refuses an auth_time "
            "that is not a finite number, and a time that is not after the "
            "second in which the flow started, less AUTH_TIME_SKEW_SECONDS.",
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
    to the next. With the database cache, ``spend_grant`` refuses a grant
    and the callback refuses its state in a transaction.
    ``ATOMIC_REQUESTS`` runs each view in one, and with ``AUTOCOMMIT``
    False the connection is always in one."""
    if not _step_up_blocks():
        return []
    if default_cache_is(DatabaseCache):
        alias = router.db_for_write(cache.cache_model_class)
        database = settings.DATABASES.get(alias, {})
        if database.get("AUTOCOMMIT") is False:
            setting = "AUTOCOMMIT False"
        elif database.get("ATOMIC_REQUESTS"):
            setting = "ATOMIC_REQUESTS"
        else:
            return []
        return [
            Warning(
                "Step-up is configured, CACHES['default'] is the database "
                f"cache, and its database {alias!r} sets {setting}. A "
                "view in a transaction cannot spend a step-up grant or "
                "complete a step-up callback.",
                hint=(
                    "Use a cache outside the database, such as Redis or "
                    "Memcached, for CACHES['default']."
                ),
                id="oidc.W012",
            )
        ]
    if not default_cache_is((LocMemCache, FileBasedCache)):
        return []
    return [
        Warning(
            "Step-up is configured but CACHES['default'] is a local-memory "
            "or file-based backend, which is not shared across processes "
            "or hosts.",
            hint=(
                "Use a shared cache, such as Redis or Memcached, for "
                "CACHES['default']. With the database cache, a grant cannot "
                "be spent in a transaction."
            ),
            id="oidc.W002",
        )
    ]


def check_step_up_popup_origin_is_set(app_configs=None, **kwargs):
    """Without an origin, each popup callback answers with a server error.
    A callback that does not answer in a popup does not read the origin,
    and a view can give its own origin, so this is a warning."""
    if not _step_up_blocks() or getattr(settings, "STEP_UP_POPUP_ORIGIN", None):
        return []
    return [
        Warning(
            "Step-up is configured but STEP_UP_POPUP_ORIGIN is not set.",
            hint=(
                "Set STEP_UP_POPUP_ORIGIN to the origin of the opener, the "
                "page that opens the step-up popup, such as "
                "https://app.example. Only a step-up callback that answers "
                "in a popup reads it. If no step-up callback answers in a "
                "popup, or each one gives its own origin, silence oidc.W004."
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
    """The bound user field when ``user_model`` has no such attribute, else
    None."""
    binding = _subject_binding(block) if isinstance(block, Mapping) else None
    if binding and not hasattr(user_model, binding[1]):
        return binding[1]
    return None


def check_step_up_subject_field_exists(app_configs=None, **kwargs):
    """A user field that does not exist fails every step-up after the user
    proves a factor. A callback can compare the claim with another value,
    so this is a warning."""
    blocks = _step_up_blocks()
    if not blocks:
        return []
    user_model = get_user_model()
    missing = {
        name: _missing_user_field(block, user_model) for name, block in blocks.items()
    }
    offenders = [f"{name} ({field!r})" for name, field in missing.items() if field]
    if not offenders:
        return []
    return [
        Warning(
            "Step-up compares a field that the user model does not have, for: "
            f"{_names(offenders)}. Every step-up then fails after the user "
            "proves a factor.",
            hint=(
                "Set STEP_UP['SUBJECT_FIELD'] to a field of the user model. If "
                "the step-up callback compares the claim with another value, "
                "silence oidc.W005."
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
    if claim == "preferred_username":
        return f"{claim!r} -> {field!r}"
    # The provider assigns an opaque claim. oidc.W006 covers an address one.
    if claim in (*OPAQUE_CLAIMS, "email", "emails"):
        return None
    # Step-up cannot tell if the provider assigns or verifies another claim.
    if field == username_field or not is_email_field(field):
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
        name: _binds_a_username(block, user_model) for name, block in blocks.items()
    }
    offenders = [f"{name} ({binding})" for name, binding in bindings.items() if binding]
    if not offenders:
        return []
    return [
        Warning(
            "Step-up identifies the user by a username, or by a claim that "
            f"the provider may not assign or verify, for: {_names(offenders)}. "
            "Another provider account can hold the same value and pass "
            "step-up with its own factor.",
            hint=(
                "Bind a claim that the provider assigns, that is unique, and "
                "that users cannot change, such as sub or a verified email. "
                "Silence oidc.W007 only when the provider gives these "
                "guarantees for this claim."
            ),
            id="oidc.W007",
        )
    ]


def _unknown_keys(block) -> Optional[str]:
    """The keys of ``block`` that step-up does not read, as one line of
    text, or None when there are none."""
    if not isinstance(block, Mapping):
        return None
    unknown = sorted((key for key in block if key not in STEP_UP_KEYS), key=str)
    return ", ".join(repr(key) for key in unknown) or None


def check_step_up_keys_are_known(app_configs=None, **kwargs):
    """Step-up does not read a key that it does not know. A misspelled key,
    such as ``REQUIRE_AUTH_TIM``, thus leaves the default in effect with no
    error. Another part of the application can read a key of its own, so
    this is a warning."""
    unknown = {name: _unknown_keys(block) for name, block in _step_up_blocks().items()}
    offenders = [f"{name} ({keys})" for name, keys in unknown.items() if keys]
    if not offenders:
        return []
    return [
        Warning(
            "Step-up does not read these STEP_UP keys, for: "
            f"{_names(offenders)}. The default of a misspelled key applies.",
            hint=(
                "Correct or remove each key. The README lists the keys that "
                "STEP_UP reads. Silence oidc.W010 only for a key that another "
                "part of the application reads."
            ),
            id="oidc.W010",
        )
    ]


#: The settings of a step-up server that hold a URL, in the order that the
#: warning names them.
_STEP_UP_URL_SETTINGS = (
    "AUTHORIZATION_ENDPOINT",
    "TOKEN_ENDPOINT",
    "JWKS_ENDPOINT",
    "ISSUER",
)
_LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


def _is_loopback(host: str) -> bool:
    """``localhost``, an address in ``127.0.0.0/8``, or ``::1``."""
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in _LOOPBACK_NETWORKS)


def _is_plain_http(value) -> bool:
    """Whether ``value`` is an http URL to a host that is not loopback. A
    URL that is not valid is reported by oidc.E003."""
    if not is_http_url(value):
        return False
    parts = urlsplit(value)
    return parts.scheme.lower() == "http" and not _is_loopback(parts.hostname)


def _plain_http_settings(server, block) -> List[str]:
    """The names of the settings of ``server`` that use plain http."""
    names = []
    for setting in _STEP_UP_URL_SETTINGS:
        value = server.get(setting)
        values = value if isinstance(value, (list, tuple)) else [value]
        if any(_is_plain_http(item) for item in values):
            names.append(setting)
    if isinstance(block, Mapping) and _is_plain_http(block.get("REDIRECT_URI")):
        names.append("STEP_UP['REDIRECT_URI']")
    return names


def check_step_up_uses_https(app_configs=None, **kwargs):
    """Plain http sends the code, the PKCE verifier and the client secret
    in clear text, and lets a network attacker change the keys that verify
    the ID token. A host on this machine is accepted, for development. A
    deployment on a network that no attacker can reach can silence this."""
    servers = _auth_servers()
    blocks = _step_up_blocks()
    plain = {
        name: _plain_http_settings(servers[name], block)
        for name, block in blocks.items()
    }
    offenders = [
        f"{name} ({', '.join(names)})" for name, names in plain.items() if names
    ]
    if blocks and _is_plain_http(getattr(settings, "STEP_UP_POPUP_ORIGIN", None)):
        offenders.append("STEP_UP_POPUP_ORIGIN")
    if not offenders:
        return []
    return [
        Warning(
            "Step-up uses plain http to a host that is not on this machine, "
            f"for: {_names(offenders)}. Plain http sends the code, the PKCE "
            "verifier and the client secret in clear text. A network "
            "attacker can also change the keys from JWKS_ENDPOINT and then "
            "sign an ID token, or read the grant that the callback posts to "
            "an http popup origin.",
            hint=(
                "Use https for each of these URLs, and for a popup origin "
                "that a view gives in code. Step-up accepts http "
                "without this warning only for localhost, 127.0.0.0/8 and "
                "::1. Silence oidc.W011 only on a network that no attacker "
                "can reach."
            ),
            id="oidc.W011",
        )
    ]


_ERROR_REPORT_CLASSES = {
    "DEFAULT_EXCEPTION_REPORTER": CallbackExceptionReporter,
    "DEFAULT_EXCEPTION_REPORTER_FILTER": CallbackExceptionReporterFilter,
}


def _names_a_subclass(setting: str, required: type) -> bool:
    """Whether the setting names ``required`` or a subclass of it. A path
    that cannot be imported gives False."""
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
        # Both are parsed, so that a bad CHECK_EMAIL_VERIFIED is left to
        # oidc.E003 and does not add this warning.
        _check, require = (
            str_to_bool(server.get(key, defaults[key]))
            for key in ("CHECK_EMAIL_VERIFIED", "REQUIRE_VERIFIED_EMAIL")
        )
    except ImproperlyConfigured:
        # OpenIDClient refuses this value, so oidc.E003 reports it.
        return True
    return bool(require)


def _verifies_no_email(block, server) -> bool:
    """Whether a binding that compares an address, with
    ``REQUIRE_VERIFIED_EMAIL`` False, has no login setting that checks
    ``email_verified`` instead."""
    if (
        not isinstance(block, Mapping)
        or block.get("REQUIRE_VERIFIED_EMAIL") is not False
    ):
        return False
    binding = _subject_binding(block)
    if not binding or not compares_an_address(*binding):
        return False
    return not _server_requires_email_verified(server)


def check_step_up_email_is_verified(app_configs=None, **kwargs):
    """With the opt-out and the server defaults, no check covers the address.
    An identity that holds the user's address unverified then passes step-up
    with its own factor. Only the server's REQUIRE_VERIFIED_EMAIL makes step-up
    verify the address that matched."""
    servers = _auth_servers()
    offenders = [
        name
        for name, block in _step_up_blocks().items()
        if _verifies_no_email(block, servers[name])
    ]
    if not offenders:
        return []
    return [
        Warning(
            "Step-up does not check that the address is verified, for: "
            f"{_names(offenders)}. STEP_UP['REQUIRE_VERIFIED_EMAIL'] is "
            "False, and the server does not require email_verified. An "
            "unverified address at the provider then passes step-up.",
            hint=(
                "Remove the opt-out, or set REQUIRE_VERIFIED_EMAIL to True on "
                "a server whose provider sends email_verified. "
                "CHECK_EMAIL_VERIFIED alone passes a token with no "
                "email_verified claim. email_verified covers only the email "
                "claim, so step-up then refuses a match in the emails list or "
                "in another claim, such as upn, unless it is the email claim. "
                "A list of ISSUER entries, or separate auth-server entries, "
                "does not bind the address to one tenant, so list only tenants "
                "that you trust, or make the step-up callback compare sub or "
                "oid and the issuer stored for the account. Silence oidc.W006 "
                "only when the provider proves address ownership in a "
                "different way."
            ),
            id="oidc.W006",
        )
    ]


def _issuers(server) -> frozenset:
    issuer = server.get("ISSUER") if isinstance(server, Mapping) else None
    entries = [issuer] if isinstance(issuer, str) else issuer
    if not isinstance(entries, (list, tuple)):
        return frozenset()
    return frozenset(entry for entry in entries if isinstance(entry, str))


def check_step_up_trusts_one_issuer(app_configs=None, **kwargs):
    """Each issuer sets its own sub, oid and address, so two issuers can give
    the same value to different accounts. This holds for an ISSUER list and
    for separate step-up servers."""
    servers = _auth_servers()
    issuers = {name: _issuers(servers[name]) for name in _step_up_blocks()}
    if len(frozenset().union(*issuers.values())) < 2:
        return []
    offenders = [name for name, accepted in issuers.items() if accepted]
    return [
        Warning(
            "Step-up accepts tokens from more than one issuer, for: "
            f"{_names(offenders)}. Another issuer can give the user's sub, oid "
            "or address to an account that it controls.",
            hint=(
                "List only issuers that you trust, or make the step-up "
                "callback compare the token's iss with the issuer stored for "
                "the user. Silence oidc.W013 when one of these is done."
            ),
            id="oidc.W013",
        )
    ]


def _cache_backend_problem() -> Optional[str]:
    """Django imports the backend only when the cache is first used, so a
    bad path would fail each step-up after the user proves a factor."""
    caches = getattr(settings, "CACHES", None)
    default = caches.get("default") if isinstance(caches, Mapping) else None
    path = default.get("BACKEND") if isinstance(default, Mapping) else None
    try:
        if isinstance(path, str) and issubclass(import_string(path), BaseCache):
            return None
    except (ImportError, TypeError):
        pass
    return (
        "CACHES['default']['BACKEND'] must be the import path of a Django "
        f"cache backend class, not {path!r}"
    )


def check_step_up_configuration(app_configs=None, **kwargs):
    """Settings that would otherwise fail only after the user has proved a
    factor at the provider. :mod:`oidc.stepup_settings` holds the rules."""
    blocks = _step_up_blocks()
    if not blocks:
        return []
    problems = [
        f"{name}: {problem}" for name in blocks for problem in server_problems(name)
    ]
    problems.extend(deployment_problems())
    problems.append(_cache_backend_problem())
    return [
        Error(f"Step-up is misconfigured: {problem}.", id="oidc.E003")
        for problem in problems
        if problem
    ]
