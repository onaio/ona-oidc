"""Rules for STEP_UP settings, shared by the system check and the URL
builder."""

import ipaddress
import json
import math
import re
from typing import Any, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from django.core.exceptions import ImproperlyConfigured

from oidc.client import RESERVED_AUTHORIZE_PARAMS
from oidc.utils import parse_bounded_int, plain_text

#: The parameters that step-up sends, and those that make the provider ignore
#: them. ``claims`` is not one, because step-up merges it.
STEP_UP_REQUEST_PARAMETERS = RESERVED_AUTHORIZE_PARAMS | {
    "prompt",
    "max_age",
    "acr_values",
    "id_token_hint",
}

#: The keys that a ``STEP_UP`` block can set.
STEP_UP_KEYS = frozenset(
    {
        "AUTH_TIME_SKEW_SECONDS",
        "CLAIM",
        "MAX_AGE",
        "MAX_AUTH_AGE_SECONDS",
        "PROMPT",
        "REDIRECT_URI",
        "REQUIRE_AUTH_TIME",
        "REQUIRE_VERIFIED_EMAIL",
        "SATISFIED_BY",
        "STATE_TTL_SECONDS",
        "SUBJECT_CLAIM",
        "SUBJECT_FIELD",
    }
)

#: What ``OpenIDClient`` raises for a login setting that it cannot read.
CLIENT_SETTING_ERRORS = (
    AttributeError,
    ImproperlyConfigured,
    KeyError,
    OverflowError,
    TypeError,
    ValueError,
)

#: How long a step-up may stay in flight unless
#: ``STEP_UP["STATE_TTL_SECONDS"]`` is set. Short, because the callback can
#: redeem a state until it expires.
STEP_UP_STATE_TTL = 5 * 60

#: How many seconds before the second in which the flow started an
#: ``auth_time`` may be. With 0, ``auth_time`` must be after that second. Set
#: ``STEP_UP["AUTH_TIME_SKEW_SECONDS"]`` only when the provider clock runs
#: behind this server. Each second lets a provider that ignores ``max_age=0``
#: reuse a session that is that much older.
DEFAULT_AUTH_TIME_SKEW_SECONDS = 0

DEFAULT_MAX_AUTH_AGE_SECONDS = 5 * 60

#: The ``max_age`` that step-up sends unless ``STEP_UP["MAX_AGE"]`` is set.
#: 0 asks the provider to authenticate the user again.
DEFAULT_MAX_AGE_SECONDS = 0

#: The most any step-up time setting may be. An older authentication is not a
#: fresh factor.
TIME_SETTING_LIMIT_SECONDS = 24 * 60 * 60


#: The Default_Ignorable_Code_Point ranges of Unicode, and the braille
#: blank and the Khitan filler. Python prints some of them, such as a
#: variation selector or a Hangul filler, but they show as nothing.
_INVISIBLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x16FE4, 0x16FE4),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def is_hidden(char: str) -> bool:
    """Whether ``char`` shows as nothing: a character that does not print,
    such as a control character, or one that prints blank, such as a
    zero-width space or a variation selector."""
    code = ord(char)
    return not char.isprintable() or any(
        low <= code <= high for low, high in _INVISIBLE_RANGES
    )


def has_space_or_hidden(value: str) -> bool:
    """Whether ``value`` holds whitespace or a hidden character.

    ``urlsplit`` drops a tab or a line break anywhere, and IDNA drops some
    characters from a host, so the parts that they give can pass where the
    text does not. The provider gets the text. A claim name with such a
    character never matches.
    """
    return any(char.isspace() or is_hidden(char) for char in value)


def is_text(value: Any) -> bool:
    """Whether ``value`` is a string that ``str()`` gives unchanged. For a
    member of an enum that mixes in ``str``, ``str()`` and ``urlencode``
    give ``Class.MEMBER``, not the value."""
    return isinstance(value, str) and str(value) == str.__str__(value)


def is_word(value: Any) -> bool:
    """Whether ``value`` is text that is not empty, with no space and no
    character that does not print."""
    return is_text(value) and bool(value) and not has_space_or_hidden(value)


def is_word_list(value: Any) -> bool:
    """Whether ``value`` is words with one space between each, as OAuth
    sends ``scope`` and ``prompt``."""
    return is_text(value) and all(is_word(word) for word in value.split(" "))


def text_problem(block, key: str, optional: bool = False) -> Optional[str]:
    """Claim names are compared exactly, so a space or a hidden character
    makes them never match. For an ``optional`` setting, None and ``""``
    mean unset, as they do at run time."""
    value = block.get(key)
    if optional and (value is None or value == ""):
        return None
    if value is not None and not is_text(value):
        return f"STEP_UP[{key!r}] must be a string"
    if not value:
        return f"STEP_UP[{key!r}] is unset"
    if has_space_or_hidden(value):
        return f"STEP_UP[{key!r}] must be text with no space or hidden character"
    return None


#: Claim names that providers send in lower case. ``CLAIM`` and
#: ``SUBJECT_CLAIM`` are compared exactly, so another case names no claim.
KNOWN_CLAIMS = frozenset(
    {"acr", "amr", "acrs", "tfp", "sub", "oid", "email", "emails", "upn"}
)


def claim_case_problem(block, key: str) -> Optional[str]:
    """A value such as ``ACR`` or ``Email`` names a known claim in the wrong
    case. Each step-up would then fail after the user proves a factor."""
    value = block.get(key)
    if not is_text(value) or value in KNOWN_CLAIMS:
        return None
    if value.lower() not in KNOWN_CLAIMS:
        return None
    return (
        f"STEP_UP[{key!r}] must be {value.lower()!r} in lower case, because "
        "claim names are compared exactly"
    )


def issuer_problem(server) -> Optional[str]:
    """Without ``ISSUER``, the ID token's ``iss`` is not checked. A user of
    another tenant of a multi-tenant provider could then hold the user's
    address and pass step-up with their own factor. A list holds the
    issuer of each tenant that the app accepts. It does not bind a user to
    one tenant, because each listed tenant can issue any address. A brace
    or an angle bracket shows a placeholder, such as ``{tenantid}`` or
    ``<tenant-id>``, that no token carries. The
    ``iss`` claim has no query and no fragment, and it is not the URL of the
    discovery document. The host must be ASCII, because a provider can
    write an international host in its ASCII form, and the check compares
    the text exactly."""
    issuer = server.get("ISSUER")
    issuers = list(issuer) if isinstance(issuer, (list, tuple)) else [issuer]
    if issuers and all(_is_issuer(value) for value in issuers):
        return None
    return (
        "ISSUER must be the issuer URL of the provider, or a list of them. "
        "Each must be an http or https URL with a valid ASCII host, no "
        "credentials, no query, no fragment, no placeholder such as {tenantid} "
        "or <tenant-id>, and no space or hidden character, and not the "
        "discovery URL, because step-up checks the iss claim"
    )


_DISCOVERY_PATH = "/.well-known/openid-configuration"


def _is_issuer(value: Any) -> bool:
    """Whether ``value`` is an issuer URL that :func:`issuer_problem`
    accepts."""
    if not is_http_url(value) or any(char in value for char in "{}<>?#"):
        return False
    parts = urlsplit(value)
    if not parts.hostname.isascii():
        return False
    return not parts.path.rstrip("/").lower().endswith(_DISCOVERY_PATH)


#: The ``prompt`` values that OpenID Connect Core defines, other than
#: ``none``. Values are case sensitive.
PROMPT_VALUES = frozenset({"login", "consent", "select_account"})


def prompt_problem(block) -> Optional[str]:
    """``""`` means no prompt at run time, as ``None`` does. With ``none``
    the provider shows no prompt, so the user cannot prove a factor. A
    provider can ignore a value that it does not know, such as ``LOGIN``."""
    prompt = block.get("PROMPT")
    if prompt in (None, ""):
        return None
    if not is_word_list(prompt):
        return (
            "STEP_UP['PROMPT'] must be text of values with one space between "
            "each, and no other space or hidden character"
        )
    values = prompt.split(" ")
    if "none" in (value.lower() for value in values):
        return "STEP_UP['PROMPT'] must not include none"
    if not all(value in PROMPT_VALUES for value in values):
        return (
            "STEP_UP['PROMPT'] must hold only login, consent or "
            "select_account, in lower case"
        )
    return None


def endpoint_query_problem(endpoint: str) -> Optional[str]:
    """The problem with the query of an http or https
    ``AUTHORIZATION_ENDPOINT``, or None. Step-up sends no ``prompt`` unless
    ``PROMPT`` is set, so a ``prompt=none`` there applies. With ``request``
    or ``request_uri``, the provider ignores the parameters that step-up
    sends. Names are compared in any case, because a provider can read
    ``Prompt`` as ``prompt``."""
    pairs = parse_qsl(urlsplit(endpoint).query, keep_blank_values=True)
    names = {name.lower() for name, _ in pairs}
    reserved = sorted(names & STEP_UP_REQUEST_PARAMETERS)
    if reserved:
        return f"AUTHORIZATION_ENDPOINT must not set {', '.join(reserved)} in its query"
    return _claims_query_problem(
        [pair for pair in pairs if pair[0].lower() == "claims"]
    )


def _refuse_json_constant(name: str) -> Any:
    """Python reads ``NaN`` and ``Infinity``, but JSON does not have them."""
    raise ValueError(f"{name} is not JSON")


def _finite_float(text: str) -> float:
    """A JSON number too large for a float, such as ``1e999``, would be
    written back as ``Infinity``, which is not JSON."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"{text} is too large for a float")
    return value


class _RepeatedMember(ValueError):
    """A JSON object names a member more than once."""

    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


def _refuse_repeated_member(pairs: list) -> dict:
    """``json.loads`` keeps only the last of two members with one name, so
    a claim that the first one asks for would be lost."""
    seen = set()
    for name, _ in pairs:
        if name in seen:
            raise _RepeatedMember(name)
        seen.add(name)
    return dict(pairs)


def _claims_query_problem(pairs: list) -> Optional[str]:
    """Step-up merges ``auth_time`` into the ``claims`` of the endpoint. A
    value that it cannot merge would be lost, with a claim that the subject
    check can need."""
    if not pairs:
        return None
    try:
        claims = json.loads(
            pairs[0][1],
            object_pairs_hook=_refuse_repeated_member,
            parse_constant=_refuse_json_constant,
            parse_float=_finite_float,
        )
    except _RepeatedMember as error:
        return (
            "the claims query of AUTHORIZATION_ENDPOINT must not name a JSON "
            f"member more than once: {error.name!r}"
        )
    except (ValueError, RecursionError):
        # RecursionError: nesting deeper than Python's recursion limit.
        claims = None
    usable = isinstance(claims, dict) and isinstance(claims.get("id_token", {}), dict)
    if pairs == [("claims", pairs[0][1])] and usable:
        return None
    return (
        "AUTHORIZATION_ENDPOINT must set claims at most once in its query, in "
        "lower case, as a JSON object whose id_token, if any, is an object"
    )


def endpoint_claims(endpoint: str) -> dict:
    """The ``claims`` request in the query of ``endpoint``, or ``{}`` when
    there is none or it is not a JSON object."""
    configured = dict(parse_qsl(urlsplit(endpoint).query)).get("claims")
    try:
        claims = json.loads(configured) if configured else {}
    except (ValueError, RecursionError):
        return {}
    return claims if isinstance(claims, dict) else {}


def requested_level_problem(
    endpoint: str, claim: str, levels: Tuple[str, ...]
) -> Optional[str]:
    """The ``claims`` query of the endpoint can ask for a value of
    ``claim``, such as an Entra ID authentication context.
    The provider then sends that value, so each value that the query asks
    for must be in ``SATISFIED_BY``."""
    id_token = endpoint_claims(endpoint).get("id_token")
    request = id_token.get(claim) if isinstance(id_token, dict) else None
    if not isinstance(request, dict):
        return None
    asked = [request["value"]] if "value" in request else []
    if "values" in request:
        values = request["values"]
        if not isinstance(values, list):
            return (
                "the claims query of AUTHORIZATION_ENDPOINT must set values "
                f"for {claim} as a JSON array"
            )
        asked.extend(values)
    if all(as_level(value) in levels for value in asked):
        return None
    return (
        f"the claims query of AUTHORIZATION_ENDPOINT asks for a value of {claim} "
        "that STEP_UP['SATISFIED_BY'] does not hold"
    )


#: The shortest and the longest code verifier that RFC 7636 section 4.1
#: allows.
PKCE_VERIFIER_MIN_LENGTH = 43
PKCE_VERIFIER_MAX_LENGTH = 128


def pkce_length_problem(server) -> Optional[str]:
    """Login uses the length only with ``USE_PKCE``, but step-up always uses
    PKCE. An unset length gives the default. Text of ASCII digits, such as
    ``"64"``, is accepted, as for the time settings. The client reads the
    length with ``int()``, so the text must also pass ``int()``."""
    if "PKCE_CODE_VERIFIER_LENGTH" not in server:
        return None
    value = server["PKCE_CODE_VERIFIER_LENGTH"]
    length = parse_bounded_int(
        value, PKCE_VERIFIER_MAX_LENGTH, PKCE_VERIFIER_MIN_LENGTH
    )
    if length is not None and _int_reads(value):
        return None
    return (
        "PKCE_CODE_VERIFIER_LENGTH must be an int, or text of digits, from "
        f"{PKCE_VERIFIER_MIN_LENGTH} to {PKCE_VERIFIER_MAX_LENGTH}, because "
        "step-up always uses PKCE"
    )


def _int_reads(value: Any) -> bool:
    """Whether ``int()`` reads ``value``. It refuses text of more digits
    than Python's limit, also when most of them are leading zeros."""
    try:
        int(value)
    except ValueError:
        return False
    return True


#: The longest wait for the provider, in seconds. ``requests`` raises
#: ``OverflowError`` for an infinite or very large time, after the user
#: proves a factor.
REQUESTS_TIMEOUT_LIMIT_SECONDS = 5 * 60


def client_problems(server, default_scope: str) -> Tuple[Optional[str], ...]:
    """The problems with the login settings that the code exchange sends.
    The provider refuses each one only after the user proves a factor."""
    return (
        _client_id_problem(server.get("CLIENT_ID")),
        _client_secret_problem(server.get("CLIENT_SECRET")),
        _scope_problem(server.get("SCOPE") or default_scope),
        _requests_timeout_problem(server.get("REQUESTS_TIMEOUT")),
    )


def _is_client_credential(value: Any) -> bool:
    """Text of the characters from %x20 to %x7E that RFC 6749 Appendix A.1
    and A.2 allow, with no space at either end. A space inside is
    allowed."""
    return (
        is_text(value)
        and bool(value)
        and all(" " <= char <= "~" for char in value)
        and value[0] != " "
        and value[-1] != " "
    )


def _client_id_problem(client_id: Any) -> Optional[str]:
    """The ID token check compares ``aud`` with the ID exactly."""
    if _is_client_credential(client_id):
        return None
    return (
        "CLIENT_ID must be text that is not empty, of the ASCII characters "
        "from space to ~, with no space at either end"
    )


def _client_secret_problem(secret: Any) -> Optional[str]:
    """A secret from a file or a secret store can end with a line break.
    The message does not show the secret."""
    if secret is None or secret == "" or _is_client_credential(secret):
        return None
    return (
        "CLIENT_SECRET must be text of the ASCII characters from space to ~, "
        "with no space at either end"
    )


def _scope_problem(scope: Any) -> Optional[str]:
    """Without ``openid``, the provider sends no ID token."""
    if is_word_list(scope) and "openid" in scope.split(" "):
        return None
    return (
        "SCOPE must be text of values with one space between each, and no "
        "other space or hidden character, and it must include openid"
    )


def _requests_timeout_problem(timeout: Any) -> Optional[str]:
    """``OpenIDClient`` refuses a time that is not a positive number, so
    only a positive time is checked here."""
    times = timeout if isinstance(timeout, (list, tuple)) else [timeout]
    too_long = [
        value
        for value in times
        if isinstance(value, (int, float)) and value > REQUESTS_TIMEOUT_LIMIT_SECONDS
    ]
    if not too_long:
        return None
    return (
        "REQUESTS_TIMEOUT must be at most "
        f"{REQUESTS_TIMEOUT_LIMIT_SECONDS} seconds, and finite"
    )


#: An ASCII host name. A browser converts an international name to this form.
_HOST_NAME = re.compile(r"[a-z0-9._-]+")


def host_is_usable(hostname: str, bracketed: bool) -> bool:
    """False for a host that is clearly not valid. It is not a full URL
    parser, so a browser can still refuse a host that passes.

    A host with a trailing dot is refused. DNS finds the same host, but a
    browser origin and the exact ``iss`` comparison do not match it.
    """
    if hostname.endswith("."):
        return False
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
    """Whether ``value`` is an absolute http or https URL with no space or
    hidden character, no literal backslash, no credentials and no host that
    is clearly invalid. A browser reads a backslash as ``/``, but Requests
    encodes it as ``%5C``."""
    if not is_text(value) or "\\" in value or has_space_or_hidden(value):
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
    bracketed = "[" in parts.netloc
    if bracketed:
        # Some Python versions give a host for text after "]".
        suffix = parts.netloc.partition("]")[2]
        if not parts.netloc.startswith("[") or (suffix and not suffix.startswith(":")):
            return False
    return host_is_usable(parts.hostname, bracketed)


def seconds_setting(
    config: dict, key: str, default: int, minimum: int = 1
) -> Optional[int]:
    """``config[key]`` as whole seconds up to a day, ``default`` when it is
    unset, None or ``""``, or None when it is not valid.

    A setting of None or ``""`` gives ``default``, not None. A result of
    None thus means a value that is not valid. The ``oidc.E003`` system
    check and ``build_step_up_url`` refuse such a value. The callback reads
    the settings again, so it uses a safe default for such a value.
    """
    value = config.get(key)
    if value is None or value == "":
        return default
    return parse_bounded_int(value, TIME_SETTING_LIMIT_SECONDS, minimum)


def state_ttl_problem(config: dict) -> Optional[str]:
    """The problem with ``STATE_TTL_SECONDS``, or None. Unset, None and
    ``""`` give the default, which has no problem. The ``oidc.E003`` check
    and the builder read this one rule."""
    if seconds_setting(config, "STATE_TTL_SECONDS", STEP_UP_STATE_TTL) is None:
        limit = TIME_SETTING_LIMIT_SECONDS
        return f"STEP_UP['STATE_TTL_SECONDS'] must be whole seconds from 1 to {limit}"
    return None


def as_level(value: Any) -> Optional[str]:
    """A claim or configured value as comparable text, or None.

    Text, because a level configured as ``2`` is sent in ``acr_values`` as
    "2" and comes back as the string "2". Never a bool, because Python treats
    True as 1 and it would satisfy a level by accident. Never blank or with
    whitespace, because ``acr_values`` separates levels with spaces. Never
    with a hidden character, because the provider does not send it back.
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    try:
        text = plain_text(value)
    except ValueError:
        # An int past Python's limit on digits cannot be written as text.
        return None
    if not text or has_space_or_hidden(text):
        return None
    return text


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
        raise ValueError("must be a list, tuple, set or frozenset")
    parsed = [as_level(item) for item in value]
    levels = [level for level in parsed if level is not None]
    if not parsed:
        raise ValueError("must list at least one level")
    if len(levels) != len(parsed):
        raise ValueError(
            "must hold only ints, or non-blank text with no space or hidden "
            "character"
        )
    if isinstance(value, (set, frozenset)):
        return tuple(sorted(levels))
    return tuple(levels)


def origin_of(value: Any) -> Optional[str]:
    """The ``scheme://host[:port]`` of a URL that :func:`is_http_url`
    accepts, or None.

    A path is dropped, as browsers drop it from a ``postMessage`` target.
    """
    if not is_http_url(value):
        return None
    parts = urlsplit(value)
    host = f"[{parts.hostname}]" if "[" in parts.netloc else parts.hostname
    port = parts.port
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")
