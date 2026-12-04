"""Rules for STEP_UP settings, shared by the system check and the URL
builder."""

import ipaddress
import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlsplit

from oidc.client import RESERVED_AUTHORIZE_PARAMS

#: The parameters that step-up sends, and those that make the provider ignore
#: them. ``claims`` is not one, because step-up merges it.
STEP_UP_REQUEST_PARAMETERS = RESERVED_AUTHORIZE_PARAMS | {
    "prompt",
    "max_age",
    "acr_values",
    "id_token_hint",
}


def text_problem(block, key: str, optional: bool = False) -> Optional[str]:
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


def prompt_problem(block) -> Optional[str]:
    """``""`` means no prompt at run time, as ``None`` does. With ``none``
    the provider shows no prompt, so the user cannot prove a factor."""
    if block.get("PROMPT") in (None, ""):
        return None
    problem = text_problem(block, "PROMPT")
    if problem:
        return problem
    if "none" in block["PROMPT"].split():
        return "STEP_UP['PROMPT'] must not include none"
    return None


def endpoint_query_problem(endpoint: str) -> Optional[str]:
    """The problem with the query of an http or https
    ``AUTHORIZATION_ENDPOINT``, or None. Step-up sends no ``prompt`` unless
    ``PROMPT`` is set, so a ``prompt=none`` there applies. With ``request``
    or ``request_uri``, the provider ignores the parameters that step-up
    sends."""
    query = urlsplit(endpoint).query
    names = {name for name, _ in parse_qsl(query, keep_blank_values=True)}
    reserved = sorted(names & STEP_UP_REQUEST_PARAMETERS)
    if reserved:
        return f"AUTHORIZATION_ENDPOINT must not set {', '.join(reserved)} in its query"
    return None


def pkce_length_problem(server) -> Optional[str]:
    """RFC 7636 section 4.1 allows a code verifier of 43 to 128 characters.
    Login uses the length only with ``USE_PKCE``, but step-up always uses
    PKCE. An unset length gives the default."""
    if "PKCE_CODE_VERIFIER_LENGTH" not in server:
        return None
    length = server["PKCE_CODE_VERIFIER_LENGTH"]
    is_int = isinstance(length, int) and not isinstance(length, bool)
    if is_int and 43 <= length <= 128:
        return None
    return (
        "PKCE_CODE_VERIFIER_LENGTH must be an int from 43 to 128, because "
        "step-up always uses PKCE"
    )


#: An ASCII host name. A browser converts an international name to this form.
_HOST_NAME = re.compile(r"[a-z0-9._-]+")


def host_is_usable(hostname: str, bracketed: bool) -> bool:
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
    return host_is_usable(parts.hostname, "[" in parts.netloc)
