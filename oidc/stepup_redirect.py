"""Validation of the step-up callback URI, shared by the system check and the
URL builder."""

import ipaddress
import re
from collections.abc import Mapping
from typing import Optional
from urllib.parse import parse_qsl, unquote, urlsplit

from django.conf import settings
from django.urls import Resolver404, resolve

from oidc.stepup_rules import has_space_or_hidden, is_http_url, is_text
from oidc.viewsets import BaseOpenIDConnectViewset

_DEFAULT_PORTS = {"http": 80, "https": 443}
# The names a provider adds to the callback query: RFC 6749 section 4.1.2,
# its error response, RFC 9207 ``iss`` and the OIDC response parameters.
_RESPONSE_NAMES = frozenset(
    {
        "code",
        "state",
        "error",
        "error_description",
        "error_uri",
        "iss",
        "id_token",
        "access_token",
        "token_type",
        "expires_in",
        "scope",
        "session_state",
    }
)


def _canonical_host(host: str) -> Optional[str]:
    """``host`` as a browser sends it: an IPv6 address in its compressed
    form, a name in its lower-case IDNA A-label form. None when the name
    cannot be encoded."""
    if ":" in host:
        try:
            return ipaddress.IPv6Address(host).compressed
        except ValueError:
            return None
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None


def _comparable_uri(uri: str) -> tuple:
    """``(scheme, host, port, path)``. The host is None when it cannot be
    put in its canonical form.

    :raises ValueError: when ``uri`` cannot be parsed, for example for an
        unclosed IPv6 bracket or a port out of range.
    """
    parts = urlsplit(uri)
    scheme = parts.scheme
    port = parts.port or _DEFAULT_PORTS.get(scheme)
    return scheme, _canonical_host(parts.hostname or ""), port, parts.path or "/"


def _routes_to_login_callback(path: str) -> bool:
    """Whether this project sends ``path`` to the login callback.

    The login route has no end anchor, so it also serves longer paths, such
    as ``callback/step-up`` or ``callbackfoo``. A query does not change the
    route.
    """
    if not getattr(settings, "ROOT_URLCONF", None):
        # A project with no URLconf serves no login callback.
        return False
    # A proxy such as nginx joins runs of slashes.
    path = re.sub("/+", "/", unquote(path)) or "/"
    # Only FORCE_SCRIPT_NAME is known when a management command runs. A
    # prefix that the server sends as SCRIPT_NAME is not seen here.
    prefix = "/" + (getattr(settings, "FORCE_SCRIPT_NAME", None) or "").lstrip("/")
    if not prefix.endswith("/"):
        prefix += "/"
    if prefix != "/" and path.startswith(prefix):
        path = "/" + path[len(prefix) :]
    candidates = [path]
    if getattr(settings, "APPEND_SLASH", True) and not path.endswith("/"):
        # CommonMiddleware redirects a path that does not resolve to the
        # same path with a slash, when that one resolves.
        candidates.append(path + "/")
    for candidate in candidates:
        try:
            match = resolve(candidate)
        except Resolver404:
            continue
        return match.url_name == "openid_connect_callback" or _is_login_callback_view(
            match.func
        )
    return False


def _is_login_callback_view(view) -> bool:
    """Whether ``view`` is an action of the login viewset that runs its
    ``callback``, on a route of any name."""
    view_class = getattr(view, "cls", None)
    actions = getattr(view, "actions", None)
    return (
        isinstance(view_class, type)
        and issubclass(view_class, BaseOpenIDConnectViewset)
        and isinstance(actions, Mapping)
        and "callback" in actions.values()
    )


def _same_path(uri: tuple) -> tuple:
    """``uri`` with its path decoded and each run of slashes made one, as a
    browser or a provider can send it."""
    scheme, host, port, path = uri
    return scheme, host, port, re.sub("/+", "/", unquote(path))


def _is_uri(candidate, target: tuple) -> bool:
    """Whether ``candidate`` is the URI ``target`` came from. A login URI that
    cannot be parsed is not the step-up one. ``target`` passed
    :func:`is_http_url`, so its host is text, and a login host of None
    never matches it."""
    if not isinstance(candidate, str):
        return False
    try:
        uri = _comparable_uri(candidate.strip())
    except ValueError:
        return False
    return _same_path(uri) == _same_path(target)


def redirect_uri_problem(block, server) -> Optional[str]:
    """What is wrong with ``block["REDIRECT_URI"]``, or None.

    The step-up callback must be its own absolute URL. The login callback
    cannot redeem a step-up state, so a step-up sent there fails after the
    user proves a factor.
    """
    uri = block.get("REDIRECT_URI")
    if not is_text(uri) or not uri.strip():
        return "STEP_UP['REDIRECT_URI'] must be a URL"
    if has_space_or_hidden(uri):
        return "STEP_UP['REDIRECT_URI'] must have no space or hidden character"
    # RFC 6749 section 3.1.2 forbids a fragment, even an empty one.
    if "#" in uri:
        return "STEP_UP['REDIRECT_URI'] must have no fragment"
    try:
        _scheme, _host, _port, path = target = _comparable_uri(uri)
    except ValueError:
        return "STEP_UP['REDIRECT_URI'] is not a valid URL"
    if not is_http_url(uri):
        return (
            "STEP_UP['REDIRECT_URI'] must be an absolute http or https URL "
            "with a valid host and no credentials"
        )
    # A browser reads a backslash as a slash and removes dot segments, so
    # the provider's redirect would reach another path.
    decoded = unquote(path)
    if "\\" in decoded or any(seg in (".", "..") for seg in decoded.split("/")):
        return (
            "STEP_UP['REDIRECT_URI'] must have no dot segment or backslash "
            "in its path"
        )
    query_names = {name for name, _ in parse_qsl(urlsplit(uri).query, True)}
    if query_names & _RESPONSE_NAMES:
        return (
            "STEP_UP['REDIRECT_URI'] must have no OAuth response name, such as "
            "code or state, in its query"
        )
    servers = getattr(settings, "OPENID_CONNECT_AUTH_SERVERS", None)
    others = servers.values() if isinstance(servers, Mapping) else ()
    login_uris = [server.get("REDIRECT_URI")] + [
        other.get("REDIRECT_URI") for other in others if isinstance(other, Mapping)
    ]
    if any(_is_uri(uri, target) for uri in login_uris) or _routes_to_login_callback(
        path
    ):
        return "STEP_UP['REDIRECT_URI'] must not go to the login callback"
    return None
