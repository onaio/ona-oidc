"""
Step-up authentication: asking an identity provider to prove a stronger
factor for an action, on top of an existing session.

Kept here rather than in each consuming application because the hard parts are
identity-provider knowledge, not application policy:

* No two providers answer the same way. Keycloak emits ``acr``, WSO2 answers
  with ``amr`` (an array of authenticator names, not RFC 8176 values), and
  Azure AD B2C with ``tfp`` or ``acr`` (a user-flow name, by a tenant
  setting). Measured on WSO2 Identity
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

import hashlib
import json
import logging
import math
import pickle
import time
from collections.abc import Mapping
from html import escape
from typing import Any, Callable, Optional, Tuple
from urllib.parse import urlencode

from django.conf import settings
from django.core.cache import cache
from django.views.decorators.debug import sensitive_variables

from oidc.client import ID_TOKEN_LEEWAY_SECONDS, NonceVerificationFailed, OpenIDClient
from oidc.stepup_rules import (
    CLIENT_SETTING_ERRORS,
    DEFAULT_AUTH_TIME_SKEW_SECONDS,
    DEFAULT_MAX_AGE_SECONDS,
    DEFAULT_MAX_AUTH_AGE_SECONDS,
    STEP_UP_STATE_TTL,
    as_level,
    endpoint_claims,
    issuer_problem,
    origin_of,
    parse_levels,
    seconds_setting,
    text_problem,
)
from oidc.stepup_settings import is_provider_url, server_settings, step_up_problems
from oidc.stepup_subject import subject_binding, verify_email_verified
from oidc.utils import (
    CacheWriteFailed,
    add_query,
    add_to_cache,
    cache_is_in_a_transaction,
    cache_problems,
    has_passed,
    is_token,
    new_token,
)

logger = logging.getLogger(__name__)

#: How far ``auth_time`` may be after the time of this server, for a provider
#: clock that runs ahead. The ID token check refuses an ``iat`` past
#: ``ID_TOKEN_LEEWAY_SECONDS`` first, so a larger value could never apply.
#: ``AUTH_TIME_SKEW_SECONDS`` is the allowance for a provider clock that runs
#: behind.
AUTH_TIME_LEEWAY_SECONDS = ID_TOKEN_LEEWAY_SECONDS

_STEP_UP_STATE_PREFIX = "oidc:step-up:"

#: The state record's name for its auth server. It is not ``auth_server``,
#: because the login nonce check accepts a cached dict by that key.
_STATE_SERVER = "step_up_auth_server"


def _step_up_state_key(state: str) -> str:
    """Namespaced away from the login flow's own state.

    A step-up state redeemable at the login callback, or the reverse, would
    let one flow's authorization be spent by the other. The key holds a hash
    of the state, because cache keys reach logs that values do not.
    """
    digest = hashlib.sha256(state.encode("utf-8", "surrogatepass")).hexdigest()
    return f"{_STEP_UP_STATE_PREFIX}{digest}"


def step_up_config(auth_server: str) -> Mapping:
    """The ``STEP_UP`` block for ``auth_server``, or ``{}`` when it is not a
    dict. The settings can change after a flow starts."""
    block = server_settings(auth_server).get("STEP_UP")
    return block if isinstance(block, Mapping) else {}


def step_up_redirect_uri(auth_server: str) -> Optional[str]:
    """``STEP_UP["REDIRECT_URI"]`` when it is text that is not blank, else
    None. It does not check the URI. :func:`build_step_up_url` refuses a URI
    that is not valid or that goes to the login callback.

    The authorize request and the code exchange must carry the same value
    (RFC 6749 4.1.3), and the login callback establishes a session, so a
    step-up sent there would re-authenticate the user as a side effect.
    """
    uri = step_up_config(auth_server).get("REDIRECT_URI")
    return uri if isinstance(uri, str) and uri.strip() else None


@sensitive_variables()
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
    be reached or cannot make the delete durable, as for a grant in
    :func:`oidc.stepup_grants.spend_grant`."""
    problems = cache_problems()
    if problems:
        logger.error("step-up: could not delete the state: %s", problems[0])
        return None
    try:
        if cache_is_in_a_transaction():
            logger.error(
                "step-up: could not delete the state: the database cache is not "
                "in autocommit mode"
            )
            return None
        return bool(cache.delete(key))
    except Exception as error:  # pylint: disable=broad-exception-caught
        logger.error("step-up: could not delete the state (%s)", type(error).__name__)
        return None


def find_step_up_auth_server() -> Optional[str]:
    """The first configured auth server carrying a ``STEP_UP`` block. A
    server that is not a dict is skipped."""
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", None)
    if not isinstance(servers, Mapping):
        return None
    for name, config in servers.items():
        if isinstance(config, Mapping) and config.get("STEP_UP"):
            return name
    return None


# Hides the PKCE verifier, the state and the nonce from error reports.
@sensitive_variables()
def build_step_up_url(
    auth_server: str, context: Optional[Mapping] = None
) -> Tuple[str, str]:
    """Return ``(authorization_url, state)`` for a step-up.

    ``context`` is opaque to this module and handed back by
    :func:`redeem_step_up`. Callers use it to carry what the redirect cannot,
    because the provider returns to a URL, not to the control the user clicked.
    It must be a mapping that the cache can pickle. ``None`` is stored as
    ``{}``.

    :raises ValueError: when ``context`` is invalid or cannot be pickled,
        or when the server or deployment has invalid step-up settings.
        The message names the first problem. :mod:`oidc.stepup_settings`
        holds the rules. No state is stored.
    :raises CacheWriteFailed: when the cache does not store the state, or
        cannot be reached. The provider would otherwise prompt the user for a
        flow that cannot complete.
    """
    context = _checked_context(context)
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
            "context": context,
            _STATE_SERVER: auth_server,
            "started_at": started_at,
            "expires_at": started_at + ttl,
            "nonce": nonce,
            # The token request must send the URI that this request sent.
            "redirect_uri": redirect_uri,
            **_provider_of(client),
        },
        ttl,
        "step-up state",
    )

    return url, state


def _provider_of(client: OpenIDClient) -> dict:
    """What identifies the provider of a flow. Redemption refuses a client
    that differs, so a code is not sent to a provider that did not issue it."""
    return {
        "issuer": client.issuer,
        "client_id": client.client_id,
        "token_endpoint": client.token_endpoint,
    }


def _same_provider(stashed: dict, client: OpenIDClient) -> bool:
    """Whether ``client`` is the provider that the flow started with. A state
    that does not record a field does not match."""
    return all(
        name in stashed and stashed[name] == value
        for name, value in _provider_of(client).items()
    )


def _checked_context(context: Any) -> Mapping:
    """``context`` as the state stores it, or ``{}`` for ``None``.

    :raises ValueError: when ``context`` is not a mapping, or the cache
        cannot pickle it. The message does not show the context. Without
        this check, the cache write fails, and the error names the cache.
    """
    if context is None:
        return {}
    if not isinstance(context, Mapping):
        raise ValueError("the step-up context must be a dict or another mapping")
    try:
        pickle.dumps(context, pickle.HIGHEST_PROTOCOL)
    except Exception:  # pylint: disable=broad-exception-caught
        raise ValueError(
            "the step-up context must hold only values that the cache can pickle"
        ) from None
    return context


def _checked_settings(auth_server: str) -> Tuple[dict, OpenIDClient, Tuple[str, ...]]:
    """``(config, client, satisfied_by)`` for a server that can start a step-up.

    :raises ValueError: for the first problem that
        :func:`oidc.stepup_settings.step_up_problems` gives.
    """
    problems = step_up_problems(auth_server)
    if problems:
        raise ValueError(f"auth server {auth_server!r}: {problems[0]}")
    config = step_up_config(auth_server)
    return config, OpenIDClient(auth_server), parse_levels(config["SATISFIED_BY"])


def _authorization_url(
    client: OpenIDClient,
    config: dict,
    satisfied_by: Tuple[str, ...],
    redirect_uri: str,
    state: str,
    nonce: str,
    challenge: str,
) -> str:
    """The authorization URL of one step-up flow. It keeps the query of the
    endpoint, and always sends ``max_age``, the PKCE challenge with S256,
    and a ``claims`` request that makes ``auth_time`` essential. It sends
    ``acr_values`` only for an ``acr`` claim, and ``prompt`` only when
    ``PROMPT`` is set."""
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
    request. :func:`_checked_settings` refuses a value that cannot be merged.
    """
    claims = endpoint_claims(endpoint)
    id_token = claims.get("id_token")
    if not isinstance(id_token, dict):
        id_token = {}
    merged = {**claims, "id_token": {**id_token, "auth_time": {"essential": True}}}
    return json.dumps(merged, separators=(",", ":"))


def _state_ttl(config: dict) -> int:
    """``STATE_TTL_SECONDS``, or the default when it is unset. Call it only
    after :func:`_checked_settings`, which refuses a bad value."""
    return seconds_setting(config, "STATE_TTL_SECONDS", STEP_UP_STATE_TTL)


def _max_age(config: dict) -> int:
    """``MAX_AGE``, or the default 0 when it is unset. Call it only after
    :func:`_checked_settings`, which refuses a bad value."""
    return seconds_setting(config, "MAX_AGE", DEFAULT_MAX_AGE_SECONDS, minimum=0)


def _with_query(endpoint: str, params: dict) -> str:
    """``endpoint`` with ``params`` added to the query that it has.

    Azure AD B2C, for example, names the user flow in that query.
    :func:`_checked_settings` refuses a query that sets a step-up parameter.
    A parameter in both keeps the value from ``params``.
    """
    return add_query(endpoint, params, urlencode(list(params.items())))


# Hides the code, the state and the PKCE verifier from error reports.
@sensitive_variables()
def redeem_step_up(
    auth_server: str,
    code: str,
    state: str,
    *,
    check_context: Callable[[dict], Optional[str]],
) -> Tuple[Optional[dict], dict, Optional[str]]:
    """Exchange ``code`` and return ``(claims, context, reason)``.

    The claims that this returns are not yet proof of anything. The caller
    must bind the callback to the session that started the flow with
    ``check_context``. Then the caller must check that the subject is the
    signed-in user with :func:`oidc.stepup_subject.verify_subject`, apply
    the email policy with :func:`verify_email_verified`, and check the
    assurance level with :func:`verify_assurance`. Only then can it grant
    access.

    On failure ``claims`` is ``None`` and ``reason`` is ``state_unknown``,
    ``storage_failed`` when the cache cannot be reached or cannot make the
    delete of the state final, ``code_absent``,
    ``client_unconfigured``, ``exchange_failed``, ``nonce_mismatch``,
    ``auth_time_invalid``, ``auth_time_stale`` or the reason that
    ``check_context`` returned. The state is spent before the exchange, so a
    failure cannot be tried again with the same authorization.

    ``check_context`` gets the stored context before the state is spent, and
    returns None to accept or a refusal reason. Any other value, such as
    ``False`` or ``""``, refuses with ``state_unbound``. It binds the flow to
    the session that started it, so it is required. A refused callback leaves
    the state and gets ``{}`` as the context. So a callback from another
    session cannot cancel the flow or read its context.
    """
    stashed, context, reason = _spend_state(auth_server, state, check_context)
    if reason is not None:
        return None, context, reason
    # A provider that refuses or a user who cancels returns ``error`` and no
    # code. The flow is over, so the state is spent, but no token request is
    # sent. A blank code is no code.
    if not isinstance(code, str) or not code.strip():
        logger.warning(
            "step-up: the callback for %r carries no authorization code", auth_server
        )
        return None, context, "code_absent"

    claims, reason = _exchange(auth_server, code, stashed)
    if claims is None:
        return None, context, reason

    if _auth_time_is_invalid(claims):
        return None, context, "auth_time_invalid"
    skew = _auth_time_skew(step_up_config(auth_server))
    if _auth_time_not_after_start(claims, stashed["started_at"], skew):
        # A provider that ignores max_age=0 answers from the existing session
        # with its original auth_time. That time can be recent and still
        # predate this flow.
        logger.warning(
            "step-up: auth_time from %r is not after the second in which the "
            "step-up started",
            auth_server,
        )
        return None, context, "auth_time_stale"

    return claims, context, None


# Hides the state and the stored PKCE verifier from error reports.
@sensitive_variables()
def _spend_state(
    auth_server: str, state: str, check_context: Callable[[dict], Optional[str]]
) -> Tuple[Optional[dict], dict, Optional[str]]:
    """``(stashed, context, reason)`` for the state of one callback.

    It reads the state, checks the server and the context, deletes the
    state and checks its deadline, in that order. ``reason`` is None when
    the state is spent. Then ``stashed`` is the stored record. Else
    ``stashed`` is None. A refusal before the delete leaves the state, and
    gives ``{}`` as the context.
    """
    if not is_token(state):
        logger.warning("step-up: malformed state for %r", auth_server)
        return None, {}, "state_unknown"
    key = _step_up_state_key(state)
    stashed = _read_state(key)
    if stashed is _UNREADABLE:
        return None, {}, "storage_failed"
    if not _state_is_well_formed(stashed):
        logger.warning(
            "step-up: unknown, expired or malformed state for %r", auth_server
        )
        return None, {}, "state_unknown"

    context = stashed.get("context", {})
    # Bind the exchange to the server that started the flow. A flow for server B
    # must not use the client ID, secret and endpoints of server A. The state
    # stays, so the callback for the correct server can still complete it.
    if stashed.get(_STATE_SERVER) != auth_server:
        logger.warning(
            "step-up: the state is not for the callback auth server %r", auth_server
        )
        return None, {}, "state_unknown"
    refusal = check_context(context)
    if refusal is not None:
        reason = refusal if isinstance(refusal, str) and refusal else "state_unbound"
        logger.warning(
            "step-up: the context check for %r refused the callback (%s)",
            auth_server,
            reason,
        )
        return None, {}, reason
    # The delete is the check, as in spend_grant. Of two callbacks for one
    # state, only one sends the code exchange.
    deleted = _delete_state(key)
    if deleted is None:
        return None, context, "storage_failed"
    if not deleted:
        logger.warning("step-up: the state for %r is already spent", auth_server)
        return None, context, "state_unknown"
    if has_passed(stashed.get("expires_at")):
        logger.warning(
            "step-up: the state for %r expired before it was spent", auth_server
        )
        return None, context, "state_unknown"
    return stashed, context, None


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
    """Whether ``value`` is an int or a float that is finite. A bool is not
    a number."""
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
    ``stashed``. The settings can change after the flow starts, so a client
    that cannot read them gives ``client_unconfigured``. So does an
    ``ISSUER`` that the builder refuses, because without it the ID token
    check does not compare ``iss``. So does a ``TOKEN_ENDPOINT`` or
    ``JWKS_ENDPOINT`` that the builder refuses, such as plain http to a host
    that is not loopback. A provider that is not the one the flow started
    with gives ``state_unknown``, and the user starts a new step-up."""
    if issuer_problem(server_settings(auth_server)):
        logger.error("step-up: ISSUER of %r is not usable", auth_server)
        return None, "client_unconfigured"
    try:
        client = OpenIDClient(auth_server)
    except CLIENT_SETTING_ERRORS as error:
        logger.error(
            "step-up: OpenIDClient cannot read the settings of %r (%s)",
            auth_server,
            type(error).__name__,
        )
        return None, "client_unconfigured"
    if not (
        is_provider_url(client.token_endpoint) and is_provider_url(client.jwks_endpoint)
    ):
        logger.error(
            "step-up: the TOKEN_ENDPOINT or JWKS_ENDPOINT of %r is not usable",
            auth_server,
        )
        return None, "client_unconfigured"
    if not _same_provider(stashed, client):
        logger.warning(
            "step-up: the provider of %r changed after the flow started", auth_server
        )
        return None, "state_unknown"
    try:
        # In the body whatever REQUEST_MODE login uses, because access logs
        # keep the URL, with the code, the verifier and the secret.
        tokens = client.retrieve_tokens_using_auth_code(
            code,
            code_verifier=stashed["code_verifier"],
            redirect_uri=stashed["redirect_uri"],
            request_mode="form_post",
        )
        id_token = tokens.get("id_token")
        claims = client.verify_and_decode_id_token(
            id_token, expected_nonce=stashed["nonce"]
        )
    except NonceVerificationFailed:
        logger.warning(
            "step-up: the nonce of the token from %r is not the one this flow sent",
            auth_server,
        )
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
    return claims, None


def _auth_time(claims: dict) -> Optional[float]:
    """``auth_time`` when it is a finite JSON number, else None."""
    auth_time = claims.get("auth_time")
    return float(auth_time) if _is_finite_number(auth_time) else None


def _auth_time_is_invalid(claims: dict) -> bool:
    """Whether the token has an ``auth_time`` that is not a finite number,
    such as text, or a JSON number too large for a float. JSON null holds no
    time, so it is absent, not invalid."""
    auth_time = claims.get("auth_time")
    if auth_time is None or _is_finite_number(auth_time):
        return False
    logger.warning(
        "step-up: auth_time is not a finite number (type %s)",
        type(auth_time).__name__,
    )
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


def _auth_time_not_after_start(claims: dict, started_at: float, skew: int) -> bool:
    """Whether the second of ``auth_time`` is not after the second in which
    the flow started, less ``skew`` seconds.

    Providers send ``auth_time`` in whole seconds and measure ``max_age``
    in whole seconds. Keycloak 26 reuses the session of the last login,
    with no prompt, in the second in which it started. WSO2 IS 7.3 does so
    for one second after it. A
    person cannot sign in with a password and a code in that second, so an
    ``auth_time`` in it is refused. A token with no ``auth_time`` gives
    False. :func:`_state_is_well_formed` has checked ``started_at``.
    """
    auth_time = _auth_time(claims)
    if auth_time is None:
        return False
    return math.floor(auth_time) <= math.floor(started_at) - skew


def _claim_matches(value: Any, accepted: Tuple[str, ...]) -> bool:
    """Any-of: a list-valued claim is satisfied by any accepted member.

    A bare string is kept whole, because ``set("gold")`` would match a
    single-character accepted value by accident. Values that are neither
    text nor whole numbers, such as objects, never match.
    """
    presented = value if isinstance(value, (list, tuple, set)) else [value]
    return any(as_level(item) in accepted for item in presented)


def _satisfied_by(config: dict) -> Tuple[str, ...]:
    """The accepted levels, or ``()`` when misconfigured. The log names the
    problem."""
    try:
        return parse_levels(config.get("SATISFIED_BY"))
    except ValueError as error:
        logger.warning("step-up: STEP_UP['SATISFIED_BY'] %s", error)
        return ()


def _claim_names(claims: dict) -> str:
    """The names in ``claims``, never their values, so that a log shows the
    settings that suit the provider."""
    return ", ".join(repr(name)[1:-1] for name in sorted(claims))


def verify_assurance(claims: dict, config: dict) -> Tuple[bool, str]:
    """``(satisfied, reason)`` for whether ``claims`` prove a fresh factor.

    Absence is never success. A valid token for the right user can carry no
    assurance claim at all, for example when the claim was requested
    voluntarily, the provider has none configured, or the grant type cannot
    honour it. Treating any returned token as proof accepts a password-only
    login as MFA.
    """
    name = config.get("CLAIM")
    claim_problem = text_problem(config, "CLAIM")
    if claim_problem:
        logger.warning("step-up: %s", claim_problem)
        return False, "claim_unconfigured"
    accepted = _satisfied_by(config)
    if not accepted:
        return False, "claim_unconfigured"
    if name not in claims:
        logger.warning(
            "step-up: %r absent from the provider's token; claims: %s",
            name,
            _claim_names(claims),
        )
        return False, "claim_absent"

    value = claims[name]
    if not _claim_matches(value, accepted):
        logger.warning("step-up: %r did not match any accepted assurance level", name)
        return False, "claim_unmatched"

    # Freshness is checked apart from strength. An old authentication can
    # satisfy a level, and then step-up does not protect the action. A
    # deployment whose provider will not return auth_time can opt out.
    # Freshness then depends only on the provider's policy. The opt-out
    # accepts only a token with no auth_time. A valid auth_time gets every
    # bound, and one that is not a finite number is refused.
    if _auth_time_is_invalid(claims):
        return False, "auth_time_invalid"
    auth_time = _auth_time(claims)
    if auth_time is None:
        if config.get("REQUIRE_AUTH_TIME") is False:
            return True, ""
        logger.warning(
            "step-up: the token has no auth_time; claims: %s", _claim_names(claims)
        )
        return False, "auth_time_absent"
    age = time.time() - auth_time
    max_age = _max_auth_age(config)
    if age > max_age or age < -AUTH_TIME_LEEWAY_SECONDS:
        return False, "auth_time_stale"
    return True, ""


# Hides the grant, in the arguments, the message and the page.
@sensitive_variables()
def render_step_up_popup(
    target_origin: str,
    grant: Any = None,
    reason: Optional[str] = None,
    nonce: Optional[str] = None,
) -> str:
    """HTML that hands a step-up result to the opener, the page that opens
    the popup.

    ``grant`` is sent only when it is a string that is not empty. Any other
    result, such as ``True`` from an application that sets a flag in the
    session, sends ``verified`` alone, so the opener cannot take it for a
    grant.

    ``target_origin`` is never ``*``. Whatever the application passes back is
    a credential for the gated action, and a permissive target hands it to any
    page listening. Returns empty unless ``target_origin`` is an http or
    https URL, such as ``https://app.example``, with no credentials, no
    space or hidden character and no host that is clearly invalid. So a
    caller can refuse loudly
    rather than ship a page whose ``postMessage`` throws inside a popup where
    nobody sees it, or posts to anyone. Only the origin of the URL is used.

    Any ``reason`` other than None is a refusal. An empty or non-text
    ``reason`` is sent as ``state_unbound``, as in :func:`redeem_step_up`.

    ``nonce`` is the request's Content-Security-Policy nonce. A policy without
    ``'unsafe-inline'`` blocks the script otherwise. A nonce that is not text
    is left out.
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
    nonce_attr = f' nonce="{escape(nonce)}"' if isinstance(nonce, str) and nonce else ""
    return (
        f"<!doctype html><title>Verification</title><script{nonce_attr}>"
        f"window.opener && window.opener.postMessage({payload}, {target});"
        "window.close();"
        "</script><p>You can close this window.</p>"
    )


__all__ = [
    "CacheWriteFailed",
    "build_step_up_url",
    "find_step_up_auth_server",
    "step_up_config",
    "subject_binding",
    "verify_email_verified",
]
