"""Error reports that hide the credentials a callback receives.

A provider that returns with GET puts the authorization code and the state in
the query. Django's report shows that query in the request URL, the GET
parameters, ``QUERY_STRING`` and every request object in the traceback.
"""

import re
from collections.abc import Mapping, MappingView
from typing import Optional
from urllib.parse import parse_qsl, urlencode

from django.http import HttpRequest
from django.utils.datastructures import MultiValueDict
from django.views.debug import ExceptionReporter, SafeExceptionReporterFilter

from rest_framework.request import Request

#: Query parameters whose values a report replaces.
CALLBACK_PARAMETERS = frozenset({"code", "state", "id_token", "access_token"})
# Keys whose values a report replaces in the traceback variables.
_HIDDEN_KEYS = CALLBACK_PARAMETERS | {
    "refresh_token",
    "code_verifier",
    "nonce",
    "grant",
    "client_secret",
    "session_state",
}

_SUBSTITUTE = SafeExceptionReporterFilter.cleansed_substitute
# How deep a filter looks into containers. A deeper one shows only its type.
_CONTAINER_DEPTH = 3
# The SSO header carries the library's bearer JWT. Django's rule does not
# match its name.
_HIDDEN_META_KEYS = frozenset({"HTTP_SSO"})
# A callback parameter at the start of a query or after a separator.
_CALLBACK_ASSIGNMENT = re.compile(
    "(?:^|[?&])(?:%s)=" % "|".join(map(re.escape, sorted(CALLBACK_PARAMETERS)))
)
#: A header name as ``request.headers`` gives it, such as ``Cookie`` or
#: ``X-Step-Up-Token``. ``str.title()`` puts a capital after a digit, as in
#: ``X-2Fa-Token``.
_HEADER_NAME = re.compile(r"[A-Z0-9][A-Za-z0-9]*(?:-[A-Z0-9][A-Za-z0-9]*)*")


def redact_query(query: str) -> str:
    """``query`` with the values of :data:`CALLBACK_PARAMETERS` replaced."""
    pairs = parse_qsl(query, keep_blank_values=True)
    if not any(name in CALLBACK_PARAMETERS for name, _ in pairs):
        return query
    return urlencode(
        [
            (name, _SUBSTITUTE if name in CALLBACK_PARAMETERS else value)
            for name, value in pairs
        ],
        safe="*",
    )


def redact_uri(uri: str) -> str:
    """``uri`` with its query passed through :func:`redact_query`."""
    path, separator, query = uri.partition("?")
    return f"{path}{separator}{redact_query(query)}" if separator else uri


def _redact_text(text: str) -> str:
    """``text`` as a URI or as a query. Servers and proxies copy the request
    line into many headers and variables, such as ``REQUEST_URI``,
    ``X-Original-URI`` or ``Referer``."""
    if not _CALLBACK_ASSIGNMENT.search(text):
        return text
    head, separator, _ = text.partition("?")
    if separator and not _CALLBACK_ASSIGNMENT.search(head):
        return redact_uri(text)
    return redact_query(text)


def redact_parameters(parameters: MultiValueDict) -> MultiValueDict:
    """A copy of ``parameters`` with :data:`CALLBACK_PARAMETERS` replaced."""
    if not any(name in parameters for name in CALLBACK_PARAMETERS):
        return parameters
    redacted = parameters.copy()
    for name in CALLBACK_PARAMETERS & set(parameters):
        redacted.setlist(name, [_SUBSTITUTE])
    return redacted


def _redact_meta_value(key, value):
    if key in _HIDDEN_META_KEYS:
        return _SUBSTITUTE
    return _redact_text(value) if isinstance(value, str) else value


def _meta_header_name(key) -> Optional[str]:
    """The META name of a request header, such as ``HTTP_X_STEP_UP_TOKEN``
    for ``X-Step-Up-Token``, or None for a key that names no header."""
    if not isinstance(key, str):
        return None
    if key.startswith("HTTP_"):
        return key
    if _HEADER_NAME.fullmatch(key):
        return "HTTP_" + key.upper().replace("-", "_")
    return None


def _is_named_pair(value) -> bool:
    """A ``(name, value)`` tuple, such as an item of a ``parse_qsl`` result
    or of ``request.GET.items()``. It holds what a dict entry holds."""
    return type(value) is tuple and len(value) == 2 and isinstance(value[0], str)


def _is_namedtuple(value) -> bool:
    """Such as a ``urlsplit`` result, whose ``query`` can hold the code."""
    return isinstance(value, tuple) and hasattr(type(value), "_fields")


def _is_container(value) -> bool:
    return (
        isinstance(value, Mapping)
        or type(value) in (list, tuple)
        or _is_namedtuple(value)
    )


class CallbackExceptionReporterFilter(SafeExceptionReporterFilter):
    """Hides callback credentials in ``META`` and in traceback variables.

    Set it as ``DEFAULT_EXCEPTION_REPORTER_FILTER``, together with
    :class:`CallbackExceptionReporter`.
    """

    def get_safe_request_meta(self, request):
        meta = super().get_safe_request_meta(request)
        if not self.is_active(request):
            return meta
        return {key: _redact_meta_value(key, value) for key, value in meta.items()}

    def get_post_parameters(self, request):
        parameters = super().get_post_parameters(request)
        if not self.is_active(request) or not isinstance(parameters, MultiValueDict):
            return parameters
        return redact_parameters(parameters)

    def get_safe_cookies(self, request):
        """Hides every value. Django's rule misses names such as ``SSO``."""
        cookies = super().get_safe_cookies(request)
        if not self.is_active(request):
            return cookies
        return dict.fromkeys(cookies, _SUBSTITUTE)

    def cleanse_special_types(self, request, value):
        return self._cleanse(request, value, depth=0)

    def _cleanse(self, request, value, depth):
        # Django's method gives text for a lazy object whose setup raises. A
        # type check before it runs that setup again, outside a try.
        value = super().cleanse_special_types(request, value)
        if not self.is_active(request):
            return value
        if isinstance(value, Request):
            # Its repr shows the full query, and it is not an HttpRequest.
            value = value._request
        if isinstance(value, HttpRequest):
            path = redact_uri(value.get_full_path())
            return f"<{type(value).__name__}: {value.method} {path!r}>"
        if isinstance(value, MultiValueDict):
            return redact_parameters(value)
        cookies = getattr(request, "COOKIES", None)
        if cookies is not None and value is cookies:
            return dict.fromkeys(value, _SUBSTITUTE)
        if isinstance(value, str):
            return _redact_text(value)
        if isinstance(value, (set, frozenset, MappingView)):
            try:
                value = list(value)
            except Exception:  # pylint: disable=broad-exception-caught
                return f"<{type(value).__name__}: not readable>"
        # A local can hold the request in a container, as the context dict
        # of DRF's exception handler does, or hold request.META or
        # request.headers itself.
        if not _is_container(value):
            return value
        if depth >= _CONTAINER_DEPTH:
            return f"<{type(value).__name__}: not shown>"
        if isinstance(value, Mapping):
            return self._cleanse_mapping(request, value, depth + 1)
        if _is_named_pair(value):
            key, item = value
            return (key, self._cleanse_entry(request, key, item, depth + 1))
        if _is_namedtuple(value):
            return value._replace(
                **{
                    name: self._cleanse_entry(request, name, item, depth + 1)
                    for name, item in zip(value._fields, value)
                }
            )
        return type(value)(self._cleanse(request, item, depth + 1) for item in value)

    def _cleanse_mapping(self, request, mapping, depth):
        """A plain dict of the entries. The repr of a mapping that is not a
        dict, such as ``request.headers``, shows each value. A mapping that
        cannot be read shows only its type."""
        try:
            items = list(mapping.items())
        except Exception:  # pylint: disable=broad-exception-caught
            return f"<{type(mapping).__name__}: not readable>"
        return {
            key: self._cleanse_entry(request, key, item, depth) for key, item in items
        }

    def _cleanse_entry(self, request, key, item, depth):
        """A dict can hold the query parameters, such as ``request.GET.dict()``
        or a ``parse_qs`` result, or ``request.META``."""
        if key in _HIDDEN_KEYS or self._is_hidden_name(key):
            return _SUBSTITUTE
        return self._cleanse(request, _redact_meta_value(key, item), depth)

    def _is_hidden_name(self, key) -> bool:
        """Django's rule for settings and the META table, for an upper-case
        key such as ``CLIENT_SECRET`` or a request header. The header key can
        be the META name or the ``request.headers`` name. For other keys,
        such as ``auth_server``, the rule would hide values on every page.
        ``cleanse_setting`` also applies the rule, but it makes a plain dict
        of a ``QueryDict``."""
        if isinstance(key, str) and key.isupper() and self.hidden_settings.search(key):
            return True
        meta_name = _meta_header_name(key)
        if meta_name is None:
            return False
        return meta_name in _HIDDEN_META_KEYS or bool(
            self.hidden_settings.search(meta_name)
        )


class CallbackExceptionReporter(ExceptionReporter):
    """Hides callback credentials in the request URL and GET parameters.

    Set it as ``DEFAULT_EXCEPTION_REPORTER``, together with
    :class:`CallbackExceptionReporterFilter`.
    """

    def get_traceback_data(self):
        data = super().get_traceback_data()
        if self.request is None or not self.filter.is_active(self.request):
            return data
        return {
            **data,
            "request_GET_items": redact_parameters(self.request.GET).items(),
            "request_insecure_uri": redact_uri(data["request_insecure_uri"]),
        }
