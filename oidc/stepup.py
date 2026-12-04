"""
Step-up authentication: asking an identity provider to prove a stronger
factor for an action, on top of an existing session.

Kept here rather than in each consuming application because the hard parts are
identity-provider knowledge, not application policy:

* No two providers answer the same way. Keycloak emits ``acr``, WSO2 answers
  with ``amr`` (an array of authenticator names, not RFC 8176 values), and
  Azure AD B2C with ``tfp`` (a user-flow name). Measured on WSO2 Identity
  Server 7.3.0, a TOTP sign-in gives ``["BasicAuthenticator", "totp"]``.
  Other versions and authenticators can differ, so read the names from a
  decoded token. The claim is configuration for that reason.
* ``acr`` on its own is session state. Measured on Keycloak 26: once a session
  has reached a level, every later authorization request for that level
  returns the claim with the ORIGINAL ``auth_time`` and prompts the user for
  nothing. ``max_age=0`` asks the provider to authenticate the user again,
  which is why MAX_AGE is sent unconditionally and defaults to 0.
* No request parameter proves which factor the user used. A provider can
  refresh ``auth_time`` and keep the assurance level of the earlier session.
  The provider must enforce the factor that the level names on every
  step-up. For the factor itself, this module checks only the claim and
  the time it gets back.

Applications keep what is theirs: which actions are gated, what to do with the
result, and how to remember that a step-up happened.
"""

import ipaddress
import json
import logging
import math
import re
import time
import uuid
from collections.abc import Mapping
from html import escape
from typing import Any, Callable, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from django.conf import settings
from django.core.cache import cache
from django.views.decorators.debug import sensitive_variables

from oidc import settings as default_settings
from oidc.client import NonceVerificationFailed, OpenIDClient
from oidc.stepup_redirect import redirect_uri_problem
from oidc.stepup_rules import (
    endpoint_query_problem,
    pkce_length_problem,
    prompt_problem,
    text_problem,
)
from oidc.utils import (
    CacheWriteFailed,
    add_to_cache,
    email_claim_is_unverified,
    has_passed,
    is_token,
    new_token,
    parse_seconds,
    without_blank_emails,
)

logger = logging.getLogger(__name__)

#: How long a step-up may stay in flight unless
#: ``STEP_UP["STATE_TTL_SECONDS"]`` is set. Short, because an outstanding state
#: is a live authorisation waiting to be redeemed.
STEP_UP_STATE_TTL = 5 * 60

#: Clock skew tolerated between this server and the provider when comparing
#: ``auth_time`` with local time.
AUTH_TIME_LEEWAY_SECONDS = 60

#: How far ``auth_time`` may fall before the start of the flow. Set
#: ``STEP_UP["AUTH_TIME_SKEW_SECONDS"]`` only when the provider clock runs
#: behind this server. Each second lets a provider that ignores ``max_age=0``
#: reuse a session that is that much older.
DEFAULT_AUTH_TIME_SKEW_SECONDS = 0

DEFAULT_MAX_AUTH_AGE_SECONDS = 5 * 60

#: The most any step-up time setting may be. An older authentication is not a
#: fresh factor.
TIME_SETTING_LIMIT_SECONDS = 24 * 60 * 60

_STEP_UP_STATE_PREFIX = "oidc:step-up:"

#: The state record's name for its auth server. It is not ``auth_server``,
#: because the login nonce check accepts a cached dict by that key.
_STATE_SERVER = "step_up_auth_server"


def _step_up_state_key(state: str) -> str:
    """Namespaced away from the login flow's own state.

    A step-up state redeemable at the login callback, or the reverse, would
    let one flow's authorization be spent by the other.
    """
    return f"{_STEP_UP_STATE_PREFIX}{state}"


def _server_config(auth_server: str) -> dict:
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", {}) or {}
    return servers.get(auth_server) or {}


def step_up_config(auth_server: str) -> dict:
    """The ``STEP_UP`` block for ``auth_server``, or ``{}``."""
    return _server_config(auth_server).get("STEP_UP") or {}


def step_up_redirect_uri(auth_server: str) -> Optional[str]:
    """The step-up callback, never the login one.

    The authorize request and the code exchange must carry the same value
    (RFC 6749 4.1.3), and the login callback establishes a session, so a
    step-up sent there would re-authenticate the user as a side effect.
    """
    uri = step_up_config(auth_server).get("REDIRECT_URI")
    return uri if isinstance(uri, str) and uri.strip() else None


def step_up_state_auth_server(state: str, unreadable: Any = None) -> Any:
    """The auth server an outstanding step-up was started against.

    None when no outstanding state matches. ``unreadable`` when the cache
    cannot be reached, which is None by default. Pass another value to tell
    the two apart. A fallback to a default server after a failed read can
    refuse a valid flow.
    """
    if not is_token(state):
        return None
    stashed = _read_state(_step_up_state_key(state))
    if stashed is _UNREADABLE:
        return unreadable
    return stashed.get(_STATE_SERVER) if isinstance(stashed, dict) else None


#: What :func:`_read_state` gives when the cache cannot be reached.
_UNREADABLE = object()


def _read_state(key: str) -> Any:
    """The stored state, or ``_UNREADABLE`` when the cache cannot be reached.
    The log gives only the error type, because the message can contain the
    key."""
    try:
        return cache.get(key)
    except Exception as error:  # pylint: disable=broad-exception-caught
        logger.error("step-up: could not read the state (%s)", type(error).__name__)
        return _UNREADABLE


def _delete_state(key: str) -> Optional[bool]:
    """Whether the delete removed the state, or None when the cache cannot
    be reached."""
    try:
        return bool(cache.delete(key))
    except Exception as error:  # pylint: disable=broad-exception-caught
        logger.error("step-up: could not delete the state (%s)", type(error).__name__)
        return None


def find_step_up_auth_server() -> Optional[str]:
    """The first configured auth server carrying a ``STEP_UP`` block."""
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", {}) or {}
    for name, config in servers.items():
        if (config or {}).get("STEP_UP"):
            return name
    return None


# Hides the PKCE verifier, the state and the nonce from error reports.
@sensitive_variables()
def build_step_up_url(
    auth_server: str, context: Optional[dict] = None
) -> Tuple[str, str]:
    """Return ``(authorization_url, state)`` for a step-up.

    ``context`` is opaque to this module and handed back by
    :func:`redeem_step_up`. Callers use it to carry what the redirect cannot,
    because the provider returns to a URL, not to the control the user clicked.

    :raises ValueError: when the server is not configured or has no
        ``STEP_UP`` dict, has no absolute http or https authorization,
        token or JWKS endpoint, has an authorization endpoint query,
        ``PKCE_CODE_VERIFIER_LENGTH``, a step-up ``REDIRECT_URI``, ``CLAIM``,
        ``SUBJECT_CLAIM``, ``SUBJECT_FIELD``, ``PROMPT`` or
        ``STATE_TTL_SECONDS`` that the ``oidc.E003`` check refuses, or has no
        valid ``SATISFIED_BY``.
    :raises CacheWriteFailed: when the cache does not store the state, or
        cannot be reached. The provider would otherwise prompt the user for a
        flow that cannot complete.
    """
    config, client, satisfied_by = _checked_settings(auth_server)
    redirect_uri = step_up_redirect_uri(auth_server)
    ttl = _state_ttl(config)

    verifier = client.generate_pkce_code_verifier()
    challenge = client.generate_pkce_code_challenge(verifier)
    state = new_token()
    nonce = new_token()
    started_at = time.time()
    url = _authorization_url(
        client, config, satisfied_by, redirect_uri, state, nonce, challenge
    )

    add_to_cache(
        _step_up_state_key(state),
        {
            "code_verifier": verifier,
            "context": context or {},
            _STATE_SERVER: auth_server,
            "started_at": started_at,
            "expires_at": started_at + ttl,
            "nonce": nonce,
            # The token request must send the URI that this request sent.
            "redirect_uri": redirect_uri,
        },
        ttl,
        "step-up state",
    )

    return url, state


def _checked_settings(auth_server: str) -> Tuple[dict, OpenIDClient, Tuple[str, ...]]:
    """``(config, client, satisfied_by)`` for a server that can start a step-up.

    :raises ValueError: for the problems that :func:`build_step_up_url` lists.
    """
    config = step_up_config(auth_server)
    if not config:
        raise ValueError(f"auth server {auth_server!r} has no STEP_UP block")
    if not isinstance(config, Mapping):
        raise ValueError(f"auth server {auth_server!r}: STEP_UP must be a dict")
    client = OpenIDClient(auth_server)
    if not is_http_url(client.authorization_endpoint):
        raise ValueError(
            f"auth server {auth_server!r} has no http or https AUTHORIZATION_ENDPOINT"
        )
    # Step-up always uses the code flow, whatever login's RESPONSE_TYPE is.
    if not is_http_url(client.token_endpoint):
        raise ValueError(
            f"auth server {auth_server!r} has no http or https TOKEN_ENDPOINT"
        )
    # The callback verifies the ID token with keys from this URL.
    if not is_http_url(client.jwks_endpoint):
        raise ValueError(
            f"auth server {auth_server!r} has no http or https JWKS_ENDPOINT"
        )
    problems = (
        redirect_uri_problem(config, _server_config(auth_server)),
        endpoint_query_problem(client.authorization_endpoint),
        pkce_length_problem(_server_config(auth_server)),
        text_problem(config, "CLAIM"),
        text_problem(config, "SUBJECT_CLAIM", optional=True),
        text_problem(config, "SUBJECT_FIELD", optional=True),
        prompt_problem(config),
        state_ttl_problem(config),
    )
    problem = next((problem for problem in problems if problem), None)
    if problem:
        raise ValueError(f"auth server {auth_server!r}: {problem}")
    # Without valid levels the callback refuses every token, so the user would
    # prove a factor for nothing.
    satisfied_by = _satisfied_by(config)
    if not satisfied_by:
        raise ValueError(f"auth server {auth_server!r} has no valid SATISFIED_BY")
    return config, client, satisfied_by


def _authorization_url(
    client: OpenIDClient,
    config: dict,
    satisfied_by: Tuple[str, ...],
    redirect_uri: str,
    state: str,
    nonce: str,
    challenge: str,
) -> str:
    """The provider's authorization URL for one step-up flow."""
    params = {
        "client_id": client.client_id,
        "response_type": "code",
        # The callback takes GET, and a cross-site form_post can arrive
        # without the SameSite=Lax session cookie that the context check
        # reads.
        "response_mode": "query",
        # The provider's own scope, not a bare ``openid``. The subject check
        # needs the claim that identifies the user, and a narrower scope than
        # login's would leave it out of the token.
        "scope": client.scope,
        "redirect_uri": redirect_uri,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        # Not optional. See the module docstring.
        "max_age": _max_age(config),
        "claims": _claims_request(client.authorization_endpoint),
    }

    # acr_values (OIDC Core 3.1.2.1) only means something when acr is the
    # claim read back. Providers keyed on amr or tfp have no standard request
    # parameter, so they are configured to always emit the claim.
    if config.get("CLAIM") == "acr":
        params["acr_values"] = " ".join(satisfied_by)

    # For providers that do not honour max_age. Azure AD B2C documents only
    # prompt=login as the way to make the user sign in again.
    prompt = config.get("PROMPT")
    if prompt:
        params["prompt"] = prompt

    return _with_query(client.authorization_endpoint, params)


def _claims_request(endpoint: str) -> str:
    """The endpoint's ``claims`` request, with ``auth_time`` made essential.

    WSO2 Identity Server leaves auth_time out of the ID token for max_age=0
    unless it is requested as an essential claim. The claims that the endpoint
    requests are kept, because a provider can release a subject claim only on
    request. A value that is not a JSON object cannot be merged, and is
    replaced.
    """
    configured = dict(parse_qsl(urlsplit(endpoint).query)).get("claims")
    try:
        claims = json.loads(configured) if configured else {}
    except ValueError:
        claims = {}
    if not isinstance(claims, dict):
        claims = {}
    id_token = claims.get("id_token")
    if not isinstance(id_token, dict):
        id_token = {}
    merged = {**claims, "id_token": {**id_token, "auth_time": {"essential": True}}}
    return json.dumps(merged, separators=(",", ":"))


def seconds_setting(
    config: dict, key: str, default: int, minimum: int = 1
) -> Optional[int]:
    """``config[key]`` as whole seconds up to a day, ``default`` when it is
    unset, None or ``""``, or None when it is not valid.

    At run time a caller uses a safe default for None. The ``oidc.E003``
    system check reports it.
    """
    value = config.get(key)
    if value is None or value == "":
        return default
    return parse_seconds(value, TIME_SETTING_LIMIT_SECONDS, minimum)


def state_ttl_problem(config: dict) -> Optional[str]:
    """The ``oidc.E003`` problem with ``STATE_TTL_SECONDS``, or None.

    :func:`build_step_up_url` refuses a bad value. It does not use the
    default.
    """
    if seconds_setting(config, "STATE_TTL_SECONDS", STEP_UP_STATE_TTL) is None:
        limit = TIME_SETTING_LIMIT_SECONDS
        return f"STEP_UP['STATE_TTL_SECONDS'] must be whole seconds from 1 to {limit}"
    return None


def _state_ttl(config: dict) -> int:
    return (
        seconds_setting(config, "STATE_TTL_SECONDS", STEP_UP_STATE_TTL)
        or STEP_UP_STATE_TTL
    )


def _max_age(config: dict) -> int:
    """0 for a bad value, so that it cannot lose the forced prompt."""
    return seconds_setting(config, "MAX_AGE", 0, minimum=0) or 0


def _with_query(endpoint: str, params: dict) -> str:
    """``endpoint`` with ``params`` added to the query that it has.

    Azure AD B2C, for example, names the user flow in that query.
    :func:`_checked_settings` refuses a query that sets a step-up parameter.
    A parameter in both keeps the value from ``params``.
    """
    parts = urlsplit(endpoint)
    kept = [
        (name, value)
        for name, value in parse_qsl(parts.query, keep_blank_values=True)
        if name not in params
    ]
    return urlunsplit(parts._replace(query=urlencode([*kept, *params.items()])))


# Hides the code, the state and the PKCE verifier from error reports, also
# for a caller that does not use StepUpCallbackMixin.
@sensitive_variables()
def redeem_step_up(
    auth_server: str,
    code: str,
    state: str,
    *,
    check_context: Callable[[dict], Optional[str]],
) -> Tuple[Optional[dict], dict, Optional[str]]:
    """Exchange ``code`` and return ``(claims, context, reason)``.

    On failure ``claims`` is ``None`` and ``reason`` is ``state_unknown``,
    ``storage_failed`` when the cache cannot be reached, ``code_absent``,
    ``exchange_failed``, ``nonce_mismatch``, ``auth_time_invalid``,
    ``auth_time_stale`` or the reason ``check_context`` returned. The state is burned before the
    exchange, so a failure cannot be retried against the same authorization.

    ``check_context`` gets the stored context before the state is burned, and
    returns None to accept or a refusal reason. Any other value, such as
    ``False`` or ``""``, refuses with ``state_unbound``. It binds the flow to
    the session that started it, so it is required. A refused callback leaves
    the state and gets ``{}`` as the context. So a callback from another
    session cannot cancel the flow or read its context.

    Returned claims are not yet proof of anything. Call :func:`verify_subject`,
    :func:`verify_email_verified` and :func:`verify_assurance` on them, as
    :class:`oidc.stepup_viewsets.StepUpCallbackMixin` does.
    """
    if not is_token(state):
        logger.warning("step-up: malformed state")
        return None, {}, "state_unknown"
    key = _step_up_state_key(state)
    stashed = _read_state(key)
    if stashed is _UNREADABLE:
        return None, {}, "storage_failed"
    if not _state_is_well_formed(stashed):
        logger.warning("step-up: unknown, expired or malformed state")
        return None, {}, "state_unknown"

    context = stashed.get("context", {})
    # Bind the exchange to the server the flow was started against. The callback
    # names the server, but with more than one step-up server a flow begun for B
    # must not be redeemed with A's client ID, secret and endpoints. The state
    # stays, so the callback for the correct server can still complete it.
    if stashed.get(_STATE_SERVER) != auth_server:
        logger.warning("step-up: callback auth server does not match the state")
        return None, {}, "state_unknown"
    refusal = check_context(context)
    if refusal is not None:
        reason = refusal if isinstance(refusal, str) and refusal else "state_unbound"
        return None, {}, reason
    # Delete-as-check, as in spend_grant: of two callbacks racing on one
    # state, only one goes on to exchange.
    deleted = _delete_state(key)
    if deleted is None:
        return None, context, "storage_failed"
    if not deleted:
        logger.warning("step-up: state already consumed")
        return None, context, "state_unknown"
    if has_passed(stashed.get("expires_at")):
        logger.warning("step-up: the state expired before it was spent")
        return None, context, "state_unknown"
    # A provider that refuses or a user who cancels returns ``error`` and no
    # code. The flow is over, so the state is spent, but no token request is
    # sent.
    if not isinstance(code, str) or not code:
        logger.warning("step-up: the callback carries no authorization code")
        return None, context, "code_absent"

    claims, reason = _exchange(auth_server, code, stashed)
    if claims is None:
        return None, context, reason

    if _auth_time_is_invalid(claims):
        return None, context, "auth_time_invalid"
    skew = _auth_time_skew(step_up_config(auth_server))
    if _authenticated_before(claims, stashed.get("started_at"), skew):
        # A provider that ignores max_age=0 answers from the existing session
        # with its original auth_time. That time can be recent and still
        # predate this flow.
        logger.warning("step-up: auth_time predates the step-up request")
        return None, context, "auth_time_stale"

    return claims, context, None


#: The state fields that hold text, and those that hold a time.
_STATE_TEXTS = ("code_verifier", "nonce", "redirect_uri", _STATE_SERVER)
_STATE_TIMES = ("started_at", "expires_at")


def _state_is_well_formed(stashed: Any) -> bool:
    """Whether ``stashed`` holds each field that the flow reads, with the
    correct type. The context belongs to the caller, so it is not checked.
    """
    if not isinstance(stashed, dict):
        return False
    texts = (stashed.get(name) for name in _STATE_TEXTS)
    times = (stashed.get(name) for name in _STATE_TIMES)
    return all(isinstance(text, str) and text for text in texts) and all(
        _is_finite_number(time_) for time_ in times
    )


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        # An int too large for a float, such as a 400-digit JSON number.
        return False


@sensitive_variables()
def _exchange(
    auth_server: str, code: str, stashed: dict
) -> Tuple[Optional[dict], Optional[str]]:
    """``(claims, reason)`` from the code exchange, checked against the nonce
    that ``stashed`` holds. :func:`_state_is_well_formed` has checked
    ``stashed``."""
    try:
        # Inside the try because OpenIDClient raises for an unknown auth
        # server, and that is a refusal like any other exchange failure.
        client = OpenIDClient(auth_server)
        tokens = client.retrieve_tokens_using_auth_code(
            code,
            code_verifier=stashed["code_verifier"],
            redirect_uri=stashed["redirect_uri"],
        )
        id_token = tokens.get("id_token")
        claims = client.verify_and_decode_id_token(
            id_token, expected_nonce=stashed["nonce"]
        )
    except NonceVerificationFailed:
        logger.warning("step-up: the token's nonce is not the one this flow sent")
        return None, "nonce_mismatch"
    except Exception as error:  # pylint: disable=broad-exception-caught
        # A provider that is down or a rejected code is a refusal. The log line
        # carries no traceback or message, because this frame holds the
        # provider's tokens and the PKCE verifier.
        logger.error(
            "step-up: could not redeem the authorization code from %r (%s)",
            auth_server,
            type(error).__name__,
        )
        return None, "exchange_failed"
    return claims or {}, None


def _auth_time(claims: dict) -> Optional[float]:
    """``auth_time`` when it is a finite JSON number, else None."""
    auth_time = claims.get("auth_time")
    return float(auth_time) if _is_finite_number(auth_time) else None


def _auth_time_is_invalid(claims: dict) -> bool:
    """Whether the token has an ``auth_time`` that is not a finite JSON
    number. JSON null holds no time, so it is absent, not invalid."""
    auth_time = claims.get("auth_time")
    if auth_time is None or _is_finite_number(auth_time):
        return False
    logger.warning("step-up: auth_time was %r, not a JSON number", auth_time)
    return True


def _max_auth_age(config: dict) -> int:
    """The default, which is short, for a bad value, so that it cannot remove
    the limit."""
    seconds = seconds_setting(
        config, "MAX_AUTH_AGE_SECONDS", DEFAULT_MAX_AUTH_AGE_SECONDS
    )
    return seconds or DEFAULT_MAX_AUTH_AGE_SECONDS


def _auth_time_skew(config: dict) -> int:
    """0 for a bad value. A skew as long as the age limit would make the
    start-of-flow check refuse nothing."""
    skew = seconds_setting(
        config, "AUTH_TIME_SKEW_SECONDS", DEFAULT_AUTH_TIME_SKEW_SECONDS, minimum=0
    )
    if skew is None or skew >= _max_auth_age(config):
        return DEFAULT_AUTH_TIME_SKEW_SECONDS
    return skew


def _authenticated_before(claims: dict, started_at: Optional[float], skew: int) -> bool:
    """Whether ``auth_time`` is before the flow started.

    The start time is rounded down, because providers send ``auth_time`` in
    whole seconds.
    """
    auth_time = _auth_time(claims)
    if auth_time is None or started_at is None:
        return False
    return auth_time < math.floor(started_at) - skew


def _as_level(value: Any) -> Optional[str]:
    """A claim or configured value as comparable text, or None.

    Text, because a level configured as ``2`` is sent in ``acr_values`` as
    "2" and comes back as the string "2". Never a bool, because Python treats
    True as 1 and it would satisfy a level by accident. Never blank or with
    whitespace, because ``acr_values`` separates levels with spaces.
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value)
    if not text or any(char.isspace() for char in text):
        return None
    return text


def _claim_matches(value: Any, accepted: Tuple[str, ...]) -> bool:
    """Any-of: a list-valued claim is satisfied by any accepted member.

    A bare string is kept whole, because ``set("gold")`` would match a
    single-character accepted value by accident. Values that are neither
    text nor whole numbers, such as objects, never match.
    """
    presented = value if isinstance(value, (list, tuple, set)) else [value]
    return any(_as_level(item) in accepted for item in presented)


#: The shapes ``SATISFIED_BY`` may take. Each is read more than once in a
#: flow, so a one-shot iterator is refused. A string is refused too, because
#: it is iterated character by character, and ``"10"`` would accept ``"1"``.
LEVEL_COLLECTIONS = (list, tuple, set, frozenset)


def parse_levels(value: Any) -> Tuple[str, ...]:
    """``SATISFIED_BY`` as the level texts to request and to accept.

    A set is sorted, so that every process sends ``acr_values`` in the same
    order.

    :raises ValueError: with the problem, when ``value`` is not a collection
        of levels or one of its entries is not a level.
    """
    if not isinstance(value, LEVEL_COLLECTIONS):
        raise ValueError("must be a list, tuple or set")
    parsed = [_as_level(item) for item in value]
    levels = [level for level in parsed if level is not None]
    if not parsed:
        raise ValueError("must list at least one level")
    if len(levels) != len(parsed):
        raise ValueError("must hold only ints, or non-blank text with no spaces")
    if isinstance(value, (set, frozenset)):
        return tuple(sorted(levels))
    return tuple(levels)


def _satisfied_by(config: dict) -> Tuple[str, ...]:
    """The accepted levels, or ``()`` when misconfigured."""
    try:
        return parse_levels(config.get("SATISFIED_BY"))
    except ValueError as error:
        logger.warning("step-up: SATISFIED_BY %s", error)
        return ()


def verify_assurance(claims: dict, config: dict) -> Tuple[bool, str]:
    """``(satisfied, reason)`` for whether ``claims`` prove a fresh factor.

    Absence is never success. A valid token for the right user can carry no
    assurance claim at all, for example when the claim was requested
    voluntarily, the provider has none configured, or the grant type cannot
    honour it. Treating any returned token as proof accepts a password-only
    login as MFA.
    """
    name = config.get("CLAIM")
    accepted = _satisfied_by(config)
    if not name or not accepted:
        logger.warning("step-up: CLAIM or SATISFIED_BY unconfigured")
        return False, "claim_unconfigured"
    if name not in claims:
        logger.warning("step-up: %r absent from the provider's token", name)
        return False, "claim_absent"

    value = claims[name]
    if not _claim_matches(value, accepted):
        logger.warning("step-up: %r was %r, none of %r", name, value, accepted)
        return False, "claim_unmatched"

    # Freshness is checked apart from strength. A level can be satisfied by an
    # authentication from hours ago, which defeats step-up for revealing a
    # credential. A deployment whose provider will not return auth_time can
    # opt out. Freshness then depends only on the provider's policy. The
    # opt-out accepts no auth_time, not one that is not a number.
    if _auth_time_is_invalid(claims):
        return False, "auth_time_invalid"
    if config.get("REQUIRE_AUTH_TIME") is False:
        return True, ""

    auth_time = _auth_time(claims)
    if auth_time is None:
        logger.warning("step-up: the token has no auth_time")
        return False, "auth_time_absent"
    age = time.time() - auth_time
    max_age = _max_auth_age(config)
    if age > max_age or age < -AUTH_TIME_LEEWAY_SECONDS:
        return False, "auth_time_stale"
    return True, ""


def _viewset_config() -> dict:
    configured = getattr(settings, "OPENID_CONNECT_VIEWSET_CONFIG", {}) or {}
    defaults = getattr(default_settings, "OPENID_CONNECT_VIEWSET_CONFIG", {})
    return {**defaults, **configured}


def subject_binding(config: Optional[dict] = None) -> Tuple[str, str]:
    """``(claim, user_field)`` step-up should compare to identify the user.

    Defaults to the email field, read from whichever claim
    ``MAP_CLAIM_TO_MODEL`` maps onto it, because that is how login resolves
    accounts. A username is not safe to default to: login rewrites it, lets
    the user pick another on a clash, and an identity provider may let anyone
    choose theirs.

    An email binding is only as safe as the application's control over email
    changes. A session that can set the account's email to an address the
    attacker holds at the provider then passes step-up with the attacker's own
    factor, so changing the email must itself require a step-up.

    ``SUBJECT_CLAIM`` and ``SUBJECT_FIELD`` on the STEP_UP block override this.
    Given only one of them, the other is found through ``MAP_CLAIM_TO_MODEL``.
    """
    config = config or {}
    mapping = _viewset_config().get("MAP_CLAIM_TO_MODEL", {}) or {}
    claim = config.get("SUBJECT_CLAIM")
    field = config.get("SUBJECT_FIELD")
    if claim and not field:
        # Login reads an unmapped ``emails`` list into the email field.
        field = mapping.get(claim, "email" if claim == "emails" else claim)
    if not claim:
        field = field or "email"
        mapped = [c for c, f in mapping.items() if f == field]
        # ``email`` falls back to ``emails``, but not the other way round, so
        # it serves providers that send either one.
        if "email" in mapped:
            mapped = [c for c in mapped if c != "emails"]
        claim = mapped[-1] if mapped else field
    return claim, field


def binds_to_email_field(config: Optional[dict] = None) -> bool:
    """Whether the binding reads into the user's email field.

    This says nothing about the claim. A claim other than ``email`` or
    ``emails`` mapped onto the email field may hold a value that the provider
    never verifies. :func:`verify_email_verified` applies only the server's
    login settings to it. :func:`subject_binding` gives the claim and the
    field.
    """
    _claim, field = subject_binding(config)
    return field == "email"


def verify_subject(claims: dict, expected: Any, config: dict) -> Tuple[bool, str]:
    """``(satisfied, reason)`` for whether the token describes ``expected``.

    :func:`verify_assurance` checks that a factor was proved. This checks who
    proved it. Without it, signing in as anybody satisfies a step-up, because
    nothing else ties the token to the caller.

    ``expected`` is a plain value the caller reads off its own user record,
    because this module does not know the user model. The match uses a
    configured claim rather than ``sub`` because applications that resolve
    accounts by username or email store no provider subject to compare.

    Only the ID token is read. A provider that releases the claim only from
    its UserInfo endpoint must be configured to put it in the ID token.
    """
    claim, _field = subject_binding(config)
    presented = _presented(claims, claim)
    if isinstance(expected, uuid.UUID):
        # Only the canonical text matches. Another spelling that uuid.UUID
        # reads, such as upper case, is a different value of the claim.
        candidates = {value for value in presented if _is_uuid_text(value)}
        wanted = str(expected)
    else:
        # Chosen by the claim, not the field. A ``sub`` read into the email
        # field is still an opaque, case-sensitive identifier.
        is_email = claim in ("email", "emails")
        candidates = {_comparable(value, is_email) for value in presented} - {None}
        wanted = _comparable(expected, is_email)

    # Fail closed when either side is absent. A provider that omits the claim,
    # or a record with no value, must not count as a match.
    if not candidates or wanted is None:
        logger.warning("step-up: cannot bind the token to a user (%r claim)", claim)
        return False, "subject_unverifiable"

    if wanted not in candidates:
        logger.warning("step-up: token subject is not the signed-in user")
        return False, "subject_mismatch"
    return True, ""


def _presented(claims: dict, claim: str) -> list:
    """The values of ``claim`` that can name the user.

    Blank addresses are dropped as login drops them, and ``email`` falls back
    to ``emails`` as login does, for providers such as Azure AD B2C that send
    only the list. Only the ``emails`` list names the user if any member
    does. A list in another claim, such as a multivalued attribute, names
    nobody.
    """
    if claim in ("email", "emails"):
        cleaned = without_blank_emails(claims)
        if claim == "email" and "email" in cleaned:
            return [cleaned["email"]]
        return cleaned.get("emails", [])
    value = claims.get(claim)
    return [] if isinstance(value, (list, tuple)) else [value]


def _is_uuid_text(value: Any) -> bool:
    """Whether ``value`` is text that ``uuid.UUID`` reads. Other values
    cannot name a user that a UUIDField identifies."""
    if not isinstance(value, str):
        return False
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _comparable(value: Any, is_email: bool) -> Optional[str]:
    """``value`` as text to compare, or None when it cannot name a user.

    Only email addresses are lowercased, because login looks them up without
    regard to case. Login does not trim an address, so this does not trim
    it. Other identifiers, such as ``sub``, can be case-sensitive, so they
    must match exactly.
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value)
    if not text.strip():
        return None
    return text.lower() if is_email else text


def verify_email_verified(
    auth_server: str, claims: dict, expected: Any, config: dict
) -> Tuple[bool, str]:
    """``(satisfied, reason)`` for whether an email binding can be trusted.

    ``expected`` is the value given to :func:`verify_subject`. For an
    ``email`` or ``emails`` binding, by default ``expected`` must be the
    token's ``email`` claim, and ``email_verified`` must be true.
    ``email_verified`` covers only the ``email`` claim, so an address that
    matched through the ``emails`` list is refused. Otherwise an identity
    that holds the user's address unverified would pass
    :func:`verify_subject` with its own factor.

    Set ``REQUIRE_VERIFIED_EMAIL`` to ``False`` in the STEP_UP block only for
    a provider that proves address ownership in a different way, or that
    sends only the ``emails`` list. The server's ``CHECK_EMAIL_VERIFIED`` and
    ``REQUIRE_VERIFIED_EMAIL`` then apply. When they check, this refuses a
    token whose ``email_verified`` covers an address other than
    ``expected``. A token with no ``email_verified`` passes unless the server
    sets ``REQUIRE_VERIFIED_EMAIL``.

    For another claim read into the email field, such as ``upn``, only the
    server settings apply, as login applies them. ``email_verified`` then
    describes the ``email`` claim, not the claim that matched. A binding to
    another field passes.
    """
    claim, field = subject_binding(config)
    by_email_claim = claim in ("email", "emails")
    if not by_email_claim and field != "email":
        return True, ""
    if not by_email_claim:
        unverified = _login_refuses(OpenIDClient(auth_server), claims)
    elif config.get("REQUIRE_VERIFIED_EMAIL") is False:
        client = OpenIDClient(auth_server)
        flag_covers_another = "email_verified" in claims and not (
            _is_the_email_claim(claims, expected)
        )
        unverified = _login_refuses(client, claims) or (
            client.check_email_verified and flag_covers_another
        )
    else:
        matched_email = _is_the_email_claim(claims, expected)
        unverified = not matched_email or email_claim_is_unverified(claims, True)
    if unverified:
        logger.warning("step-up: the address that matched is not verified")
        return False, "email_unverified"
    return True, ""


def _login_refuses(client: OpenIDClient, claims: dict) -> bool:
    """Whether login refuses ``claims`` for an address in the email field."""
    return client.check_email_verified and email_claim_is_unverified(
        claims, client.require_verified_email
    )


def _is_the_email_claim(claims: dict, expected: Any) -> bool:
    """Whether ``expected`` is the address in the token's ``email`` claim."""
    address = _comparable(without_blank_emails(claims).get("email"), True)
    return address is not None and address == _comparable(expected, True)


#: An ASCII host name. A browser converts an international name to this form.
_HOST_NAME = re.compile(r"[a-z0-9._-]+")


def _host_is_usable(hostname: str, bracketed: bool) -> bool:
    """False for a host that is clearly not valid. It is not a full URL
    parser, so a browser can still refuse a host that passes."""
    try:
        if bracketed:
            return ipaddress.IPv6Address(hostname).scope_id is None
        if hostname.rsplit(".", 1)[-1].isdigit():
            ipaddress.IPv4Address(hostname)
            return True
        ascii_name = hostname.encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        return False
    return bool(_HOST_NAME.fullmatch(ascii_name.lower()))


def is_http_url(value: Any) -> bool:
    """Whether ``value`` is an absolute http or https URL with no space at
    either end, no credentials and no host that is clearly invalid."""
    if not isinstance(value, str) or value != value.strip():
        return False
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return False
    if "@" in parts.netloc or port == 0:
        return False
    return _host_is_usable(parts.hostname, "[" in parts.netloc)


def origin_of(value: Any) -> Optional[str]:
    """The ``scheme://host[:port]`` of an http or https URL, or None.

    A path is dropped, as browsers drop it from a ``postMessage`` target.
    """
    if not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    bracketed = "[" in parts.netloc
    if "@" in parts.netloc or port == 0:
        return None
    if not _host_is_usable(parts.hostname, bracketed):
        return None
    host = f"[{parts.hostname}]" if bracketed else parts.hostname
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def render_step_up_popup(
    target_origin: str,
    grant: Optional[str] = None,
    reason: Optional[str] = None,
    nonce: Optional[str] = None,
) -> str:
    """HTML that hands a step-up result to the window that opened it.

    ``grant`` is sent only when it is a string that is not empty. Any other
    result, such as ``True`` from an application that sets a flag in the
    session, sends ``verified`` alone, so the opener cannot take it for a
    grant.

    ``target_origin`` is never ``*``. Whatever the application passes back is
    a credential for the gated action, and a permissive target hands it to any
    page listening. Returns empty unless ``target_origin`` is an http or
    https URL, such as ``https://app.example``, with no credentials and no
    host that is clearly invalid. So a caller can refuse loudly
    rather than ship a page whose ``postMessage`` throws inside a popup where
    nobody sees it, or posts to anyone. Only the origin of the URL is used.

    Any ``reason`` other than None is a refusal. An empty or non-text
    ``reason`` is sent as ``state_unbound``, as in :func:`redeem_step_up`.

    ``nonce`` is the request's Content-Security-Policy nonce. A policy without
    ``'unsafe-inline'`` blocks the script otherwise.
    """
    origin = origin_of(target_origin)
    if not origin:
        return ""
    if reason is not None:
        refusal = reason if isinstance(reason, str) and reason else "state_unbound"
        message = {"type": "oidc-step-up", "error": refusal}
    else:
        message = {"type": "oidc-step-up", "verified": True}
        if isinstance(grant, str) and grant:
            message["grant"] = grant
    # A JavaScript value, so json.dumps rather than HTML escaping. Escaping
    # "<" stops a "</script>" inside it from ending the block early.
    payload = json.dumps(message).replace("<", "\\u003c")
    target = json.dumps(origin).replace("<", "\\u003c")
    nonce_attr = f' nonce="{escape(nonce)}"' if nonce else ""
    return (
        f"<!doctype html><title>Verification</title><script{nonce_attr}>"
        f"window.opener && window.opener.postMessage({payload}, {target});"
        "window.close();"
        "</script><p>You can close this window.</p>"
    )


__all__ = [
    "CacheWriteFailed",
    "build_step_up_url",
    "verify_email_verified",
]
