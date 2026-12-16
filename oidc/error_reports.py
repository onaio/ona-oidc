"""Error reports that hide the credentials a callback receives.

A provider that returns with GET puts the authorization code and the state in
the query. Django's report shows that query in the request URL, the GET
parameters, ``QUERY_STRING`` and every request object in the traceback.
"""

from collections.abc import Mapping, MappingView, ValuesView

from django.http import HttpRequest
from django.http.response import HttpResponseRedirectBase
from django.utils.datastructures import MultiValueDict
from django.views.debug import ExceptionReporter, SafeExceptionReporterFilter

from rest_framework.request import Request
from rest_framework.serializers import BaseSerializer

from oidc.error_report_redaction import (
    HIDDEN_NAMES,
    PARAMETER_NAMES,
    SUBSTITUTE,
    ExceptionSummary,
    TypedList,
    is_hidden_cookie,
    is_hidden_meta_name,
    is_named_pair,
    is_namedtuple,
    is_other_sequence,
    is_request_header_name,
    meta_header_name,
    redact_bytes,
    redact_cause,
    redact_key,
    redact_meta_value,
    redact_parameters,
    redact_text,
    redact_uri,
    redirect_summary,
    text_of,
)

# How deep a filter looks into containers. A deeper one shows only its type.
_CONTAINER_DEPTH = 3


def _not_shown(value) -> str:
    """The text that the report shows in place of ``value``: its type."""
    return f"<{type(value).__name__}: not shown>"


def _is_container(value) -> bool:
    """Whether the filter looks into ``value``: a mapping, a list, a tuple
    or another sequence."""
    return (
        isinstance(value, Mapping)
        or isinstance(value, (list, tuple))
        or is_other_sequence(value)
    )


class CallbackExceptionReporterFilter(SafeExceptionReporterFilter):
    """Hides callback credentials in ``META``, POST parameters, cookies and
    traceback variables.

    Set it as ``DEFAULT_EXCEPTION_REPORTER_FILTER``, together with
    :class:`CallbackExceptionReporter`.
    """

    def cleanse_setting(self, key, value):
        """Django looks only into a ``dict``. Another mapping, such as a
        ``MappingProxyType``, is read as a dict, so that a key such as
        ``CLIENT_SECRET`` in it is hidden too. A value under a name that
        Django hides is not read, because a lazy value can raise when read."""
        if isinstance(key, str) and self.hidden_settings.search(key):
            return self.cleansed_substitute
        try:
            if isinstance(value, Mapping) and not isinstance(value, dict):
                value = dict(value.items())
        except Exception:  # pylint: disable=broad-exception-caught
            value = f"<{type(value).__name__}: not readable>"
        return super().cleanse_setting(key, value)

    def get_safe_request_meta(self, request):
        """Django's META table, with each credential that it holds hidden."""
        meta = super().get_safe_request_meta(request)
        if not self.is_active(request):
            return meta
        return {key: redact_meta_value(key, value) for key, value in meta.items()}

    def get_post_parameters(self, request):
        """Django's POST parameters, with each credential hidden."""
        parameters = super().get_post_parameters(request)
        if not self.is_active(request) or not isinstance(parameters, MultiValueDict):
            return parameters
        return redact_parameters(parameters)

    def get_safe_cookies(self, request):
        """Hides every value. Django's rule misses names such as ``SSO``."""
        cookies = super().get_safe_cookies(request)
        if not self.is_active(request):
            return cookies
        return dict.fromkeys(cookies, SUBSTITUTE)

    def get_traceback_frame_variables(self, request, tb_frame):
        """Hides a variable whose name is in ``HIDDEN_NAMES``, such as
        ``code`` or ``nonce``."""
        variables = super().get_traceback_frame_variables(request, tb_frame)
        if not self.is_active(request):
            return variables
        return {
            name: SUBSTITUTE if name in HIDDEN_NAMES else value
            for name, value in variables
        }.items()

    def cleanse_special_types(self, request, value):
        """A traceback variable with each credential that it holds hidden."""
        return self._cleanse(request, value, depth=0)

    def _cleanse(self, request, value, depth):
        """``value`` at ``depth`` containers down. A value that the rules
        cannot read shows only its type."""
        # Django's method gives text for a lazy object whose setup raises. A
        # type check before it runs that setup again, outside a try.
        value = super().cleanse_special_types(request, value)
        if not self.is_active(request):
            return value
        try:
            return self._cleanse_active(request, value, depth)
        except Exception:  # pylint: disable=broad-exception-caught
            # A report that fails to render is lost, so hide the value.
            return _not_shown(value)

    def _cleanse_active(self, request, value, depth):
        """``value`` through the rule for its type. Only an active filter
        calls it."""
        if isinstance(value, Request):
            # Its repr shows the full query, and it is not an HttpRequest.
            value = value._request
        if isinstance(value, HttpRequest):
            path = redact_uri(value.get_full_path())
            return f"<{type(value).__name__}: {value.method} {path!r}>"
        if isinstance(value, HttpResponseRedirectBase):
            return redirect_summary(value)
        cookies = getattr(request, "COOKIES", None)
        if cookies is not None and value is cookies:
            return dict.fromkeys(value, SUBSTITUTE)
        if isinstance(value, str):
            return redact_text(value)
        if isinstance(value, (bytes, bytearray)):
            return redact_bytes(value)
        if isinstance(value, BaseException):
            # Its repr shows its text, which can quote the callback URL.
            return ExceptionSummary(value)
        if isinstance(value, BaseSerializer):
            # Its repr shows the request data, such as a grant not yet spent.
            return _not_shown(value)
        if isinstance(value, ValuesView):
            # A value without its key cannot show which rule applies.
            return _not_shown(value)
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
            return _not_shown(value)
        return self._cleanse_container(request, value, depth + 1)

    def _cleanse_container(self, request, value, depth):
        """A copy of a container, with each key and item cleansed."""
        if isinstance(value, MultiValueDict):
            return redact_parameters(
                value, lambda item: self._cleanse(request, item, depth), self._hides_key
            )
        if isinstance(value, Mapping):
            return self._cleanse_mapping(request, value, depth)
        if is_named_pair(value):
            key, item = value
            pair = (redact_key(key), self._cleanse_entry(request, key, item, depth))
            return type(value)(pair)
        if is_namedtuple(value):
            return value._replace(
                **{
                    name: self._cleanse_entry(request, name, item, depth)
                    for name, item in zip(value._fields, value)
                }
            )
        items = [self._cleanse(request, item, depth) for item in value]
        if type(value) in (list, tuple):
            return type(value)(items)
        return TypedList(type(value).__name__, items)

    def _cleanse_mapping(self, request, mapping, depth):
        """A plain dict of the entries. The repr of a mapping that is not a
        dict, such as ``request.headers``, shows each value. A mapping that
        cannot be read shows only its type."""
        try:
            items = list(mapping.items())
        except Exception:  # pylint: disable=broad-exception-caught
            return f"<{type(mapping).__name__}: not readable>"
        return {
            redact_key(key): self._cleanse_entry(request, key, item, depth)
            for key, item in items
        }

    def _cleanse_entry(self, request, key, item, depth):
        """A dict can hold the query parameters, such as ``request.GET.dict()``
        or a ``parse_qs`` result, ``request.META`` or a copy of
        ``request.COOKIES``."""
        if self._hides_key(key):
            return SUBSTITUTE
        return self._cleanse(request, item, depth)

    def _hides_key(self, key) -> bool:
        """The rule for a key of a dict, a ``QueryDict`` or a pair. A bytes
        key gets the rule for its text. A key that holds a secret, such as
        the URL of ``build_step_up_url``, hides its value too, because the
        value is often the same secret."""
        name = text_of(key)
        return (
            name in PARAMETER_NAMES
            or is_hidden_cookie(name)
            or self._is_hidden_name(name)
            or redact_key(key) != key
        )

    def _is_hidden_name(self, key) -> bool:
        """Django's rule for settings and the META table applies to an
        upper-case key, such as ``CLIENT_SECRET``, and to a
        ``request.headers`` name, such as ``X-Api-Key``. A header name that
        the library hides, such as ``authorization`` or ``cookie``, is
        hidden in any case. Django's rule is not used for other keys, such
        as ``auth_server`` or ``keycloak``, because it would hide values on
        every page. ``cleanse_setting`` also applies the rule, but it makes
        a plain dict of a ``QueryDict``. A server can keep the dots of a
        header name, such as ``X.Step.Up.Grant``, so a dot counts as ``-``."""
        if is_hidden_meta_name(key):
            return True
        if isinstance(key, str) and key.isupper() and self.hidden_settings.search(key):
            return True
        header = key.replace(".", "-") if isinstance(key, str) else key
        meta_name = meta_header_name(header)
        if meta_name is None:
            return False
        if is_hidden_meta_name(meta_name):
            return True
        return is_request_header_name(header) and bool(
            self.hidden_settings.search(meta_name)
        )


class CallbackExceptionReporter(ExceptionReporter):
    """Hides callback credentials in the request URL, the GET parameters and
    the text of the error, of its notes and of each cause.

    Set it as ``DEFAULT_EXCEPTION_REPORTER``, together with
    :class:`CallbackExceptionReporterFilter`.
    """

    def get_traceback_data(self):
        """Django's report data, with each credential in the URL, the GET
        parameters and the error text hidden."""
        data = super().get_traceback_data()
        if not self.filter.is_active(self.request):
            return data
        data = {**data, **self._redacted_error_text(data)}
        if self.request is None:
            return data
        return {
            **data,
            "request_GET_items": redact_parameters(self.request.GET).items(),
            "request_insecure_uri": redact_uri(data["request_insecure_uri"]),
        }

    def _redacted_error_text(self, data) -> dict:
        """An error message can quote a URL with its query, such as the
        callback URL."""
        frames = [
            {**frame, "exc_cause": redact_cause(frame.get("exc_cause"))}
            for frame in data["frames"]
        ]
        redacted = {"frames": frames}
        if frames:
            redacted["lastframe"] = frames[-1]
        if "exception_value" in data:
            redacted["exception_value"] = redact_text(data["exception_value"])
        if "exception_notes" in data:
            notes = getattr(self.exc_value, "__notes__", [])
            redacted["exception_notes"] = "\n" + "\n".join(
                redact_text(str(note)) for note in notes
            )
        return redacted
