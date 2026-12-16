"""Rules that find credentials in the values that an error report shows."""

import re
from collections import UserList, deque
from typing import Optional
from urllib.parse import parse_qsl, unquote_plus, urlencode

from django.conf import settings
from django.utils.datastructures import MultiValueDict
from django.views.debug import SafeExceptionReporterFilter

from oidc.login_binding import login_browser_cookie_name

#: Names whose values a report replaces: in a query, in the GET and POST
#: parameters, in a dict key and in a traceback variable.
HIDDEN_NAMES = frozenset(
    {
        "code",
        "state",
        "id_token",
        "oidc_id_token",
        "access_token",
        "refresh_token",
        "code_verifier",
        "nonce",
        "grant",
        "client_secret",
        "session_state",
        # The Keycloak session ID that session_state also gives.
        "sid",
        "id_token_hint",
        "login_continuation",
    }
)
#: :data:`HIDDEN_NAMES` and the CSRF form field, which gives the CSRF secret.
#: These names are hidden in a query, in the GET and POST parameters and in
#: a dict key, but not in a traceback variable.
PARAMETER_NAMES = HIDDEN_NAMES | {"csrfmiddlewaretoken"}

SUBSTITUTE = SafeExceptionReporterFilter.cleansed_substitute
# The SSO header carries the library's bearer JWT, and the CSRF middleware
# puts the CSRF cookie in META. Django's rule does not match these names. The
# other headers are here too, so that a project that changes
# ``hidden_settings`` still hides them.
_HIDDEN_META_KEYS = frozenset(
    {
        "HTTP_SSO",
        "CSRF_COOKIE",
        "HTTP_AUTHORIZATION",
        "HTTP_PROXY_AUTHORIZATION",
        "HTTP_COOKIE",
        "HTTP_X_STEP_UP_TOKEN",
    }
)
# A hidden name after any character that cannot be part of a name: the
# start of a query, a separator, or a quote mark when an error quotes a raw
# query.
_ASSIGNMENT = re.compile(
    "(?<![A-Za-z0-9_.~-])(?:%s)=" % "|".join(map(re.escape, sorted(PARAMETER_NAMES)))
)
# How many times text can be percent-encoded and still be found.
_DECODE_LIMIT = 3
#: A header name in any case, such as ``Cookie``, ``X-Step-Up-Token`` or
#: ``authorization``: letters and digits, in parts joined with ``-``.
_HEADER_NAME = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*")
#: A header name as ``request.headers`` gives it, such as ``Cookie`` or
#: ``X-Step-Up-Token``. ``str.title()`` puts a capital after a digit, as in
#: ``X-2Fa-Token``.
_REQUEST_HEADER_NAME = re.compile(r"[A-Z0-9][A-Za-z0-9]*(?:-[A-Z0-9][A-Za-z0-9]*)*")
_LOGIN_BROWSER_COOKIES = frozenset(
    login_browser_cookie_name(mode) for mode in ("query", "form_post")
)


def holds_secret(text: str) -> bool:
    """True when ``text``, or a percent-decoded copy of it, assigns a value
    to one of :data:`PARAMETER_NAMES`."""
    for _ in range(_DECODE_LIMIT):
        if _ASSIGNMENT.search(text):
            return True
        decoded = unquote_plus(text)
        if decoded == text:
            return False
        text = decoded
    return bool(_ASSIGNMENT.search(text))


def redact_query(query: str) -> str:
    """``query`` with each value hidden that holds a credential. A value
    holds one when its name is in :data:`PARAMETER_NAMES`, or when it holds a
    query with such a name, such as ``next=%2Fcb%3Fcode%3D...``."""
    pairs = parse_qsl(query, keep_blank_values=True)
    if any(holds_secret(name) for name, _ in pairs):
        return SUBSTITUTE
    redacted = [
        (name, SUBSTITUTE if holds_secret(f"{name}={value}") else value)
        for name, value in pairs
    ]
    if redacted == pairs:
        return query
    return urlencode(redacted, safe="*", errors="backslashreplace")


def redact_uri(uri: str) -> str:
    """``uri`` with its query passed through :func:`redact_query` and its
    fragment through :func:`redact_text`. An implicit flow sends the token
    in the fragment."""
    location, hash_mark, fragment = uri.partition("#")
    path, separator, query = location.partition("?")
    if separator:
        location = f"{path}{separator}{redact_query(query)}"
    return f"{location}{hash_mark}{redact_text(fragment)}"


_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")


def redact_text(text: str) -> str:
    """``text`` as a URI or as a query. Servers and proxies copy the request
    line into many headers and variables, such as ``REQUEST_URI``,
    ``X-Original-URI`` or ``Referer``. It finds a hidden name only as a query
    parameter, so text in another format, such as JSON, is not redacted.

    When each credential is inside quote marks, such as an error message
    that quotes a URL, only the quoted parts are redacted, so the rest of
    the message stays readable."""
    if not holds_secret(text):
        return text
    if not holds_secret(_QUOTED.sub("", text)):
        return _QUOTED.sub(_redact_quoted, text)
    return _redact_whole(text)


def _redact_quoted(match) -> str:
    quoted = match.group(0)
    return quoted[0] + redact_text(quoted[1:-1]) + quoted[-1]


def _redact_whole(text: str) -> str:
    head, separator, _ = text.partition("?")
    if separator and not holds_secret(head):
        return redact_uri(text)
    return redact_query(text)


def redact_bytes(value):
    """``value`` as Latin-1 text through :func:`redact_text`. Latin-1 can
    decode each byte."""
    text = bytes(value).decode("latin-1")
    redacted = redact_text(text)
    if redacted == text:
        return value
    return type(value)(redacted.encode("latin-1"))


def redact_key(key):
    """``key`` through :func:`redact_text` when it is text or bytes. A key
    can be a URL, such as the first item of ``build_step_up_url``'s
    result."""
    if isinstance(key, str):
        return redact_text(key)
    if isinstance(key, (bytes, bytearray)):
        return redact_bytes(key)
    return key


def _redact_parameter(value):
    """A parameter value through :func:`redact_text` when it is text."""
    return redact_text(value) if isinstance(value, str) else value


def is_parameter_name(name) -> bool:
    """Whether ``name``, as text, is in :data:`PARAMETER_NAMES`."""
    return text_of(name) in PARAMETER_NAMES


def redact_parameters(
    parameters: MultiValueDict,
    redact_value=_redact_parameter,
    hides_name=is_parameter_name,
):
    """A copy of ``parameters``. A name for which ``hides_name`` is true
    gets the substitute. Each other value goes through ``redact_value``.
    Each name goes through :func:`redact_key`."""
    return MultiValueDict(
        {
            redact_key(name): (
                [SUBSTITUTE]
                if hides_name(name)
                else [redact_value(value) for value in values]
            )
            for name, values in parameters.lists()
        }
    )


def text_of(key):
    """``key`` as text when it is bytes, such as a name in a ``parse_qsl``
    result for bytes. Other keys stay as they are."""
    if isinstance(key, (bytes, bytearray)):
        return bytes(key).decode("latin-1")
    return key


def is_hidden_meta_name(key) -> bool:
    """A META name that Django's rule does not hide, but that holds a
    credential. A header name that contains ``GRANT`` can hold a step-up
    grant, such as ``HTTP_X_STEP_UP_GRANT``."""
    if not isinstance(key, str):
        return False
    return key in _HIDDEN_META_KEYS or (key.startswith("HTTP_") and "GRANT" in key)


def is_request_header_name(key) -> bool:
    """Whether ``key`` has the shape of a ``request.headers`` name, such as
    ``X-Step-Up-Token``, or of a META header name, such as
    ``HTTP_X_STEP_UP_TOKEN``. Django's rule applies to these shapes only.
    A lower-case key, such as ``keycloak``, does not have them."""
    if not isinstance(key, str):
        return False
    return key.startswith("HTTP_") or bool(_REQUEST_HEADER_NAME.fullmatch(key))


def is_hidden_cookie(key) -> bool:
    """The session cookie, the CSRF cookie, the library's ``SSO`` cookie or
    a login browser cookie, such as in a copy of ``request.COOKIES``."""
    return isinstance(key, str) and (
        key in {settings.SESSION_COOKIE_NAME, settings.CSRF_COOKIE_NAME, "SSO"}
        or key in _LOGIN_BROWSER_COOKIES
    )


def redact_meta_value(key, value):
    """A META value: the substitute for a hidden name, else the value
    through :func:`redact_text` when it is text."""
    if is_hidden_meta_name(key):
        return SUBSTITUTE
    return redact_text(value) if isinstance(value, str) else value


def meta_header_name(key) -> Optional[str]:
    """The META name of a request header, such as ``HTTP_X_STEP_UP_TOKEN``
    for ``X-Step-Up-Token`` or ``x-step-up-token``, or None for a key that
    names no header. The case of the key has no effect."""
    if not isinstance(key, str):
        return None
    if key.upper().startswith("HTTP_"):
        return key.upper()
    if _HEADER_NAME.fullmatch(key):
        return "HTTP_" + key.upper().replace("-", "_")
    return None


def is_named_pair(value) -> bool:
    """A ``(name, value)`` tuple, such as an item of a ``parse_qsl`` result
    or of ``request.GET.items()``, or the same pair as a list, as after a
    JSON round trip. It holds what a dict entry holds."""
    return (
        type(value) in (tuple, list)
        and len(value) == 2
        and isinstance(value[0], (str, bytes, bytearray))
    )


def is_namedtuple(value) -> bool:
    """Such as a ``urlsplit`` result, whose ``query`` can hold the code."""
    return isinstance(value, tuple) and hasattr(type(value), "_fields")


def is_other_sequence(value) -> bool:
    """A sequence other than a ``list`` or a ``tuple``, such as a ``deque``,
    a ``UserList`` or a form's ``ErrorList``. Its repr shows each item."""
    return (
        isinstance(value, (list, tuple, deque, UserList))
        and type(value) not in (list, tuple)
        and not is_namedtuple(value)
    )


class TypedList(list):
    """A list of the redacted items of another sequence. Its repr gives the
    type of that sequence, such as ``<ErrorList: [...]>``."""

    def __init__(self, type_name: str, items):
        super().__init__(items)
        self.type_name = type_name

    def __repr__(self):
        return f"<{self.type_name}: {super().__repr__()}>"


def _error_text(error: BaseException) -> Optional[str]:
    """``str(error)``, or None when its ``__str__`` raises."""
    try:
        return str(error)
    except Exception:
        return None


class ExceptionSummary:
    """An error as its type and its redacted text. Its repr is
    ``TypeName('text')``, as the repr of an error with one argument is, or
    the type name alone when the error has no text."""

    def __init__(self, error: BaseException):
        text = _error_text(error)
        name = type(error).__name__
        self.text = name if text is None else f"{name}({redact_text(text)!r})"

    def __repr__(self):
        return self.text


def redact_cause(cause):
    """``cause`` as its redacted text, or ``cause`` itself when its text
    holds no credential. A report shows the text of each cause in a
    chain. A cause with no text gives its type name."""
    if cause is None:
        return None
    text = _error_text(cause)
    if text is None:
        return type(cause).__name__
    redacted = redact_text(text)
    return cause if redacted == text else redacted


def redirect_summary(response) -> str:
    """The type, status and URL of a redirect response, with each
    credential in the query or the fragment hidden. Its repr would show
    the whole URL."""
    location, separator, fragment = response.url.partition("#")
    url = f"{redact_text(location)}{separator}{redact_text(fragment)}"
    return f"<{type(response).__name__}: {response.status_code} {url!r}>"
