"""Tests for module oidc.error_reports"""

import sys
import uuid

from django.test import RequestFactory, SimpleTestCase, override_settings
from django.views.debug import ExceptionReporter, SafeExceptionReporterFilter

from rest_framework.request import Request

from oidc.error_reports import (
    CallbackExceptionReporter,
    CallbackExceptionReporterFilter,
)


def _failing_hook(request):
    raise RuntimeError("the application hook failed")


def _rendered_report(request, reporter_class, hook_argument=None) -> str:
    """The text and HTML reports for an error that escapes a callback.

    Takes only the request, so that no local here holds the credentials.
    """
    try:
        _failing_hook(request if hook_argument is None else hook_argument)
    except RuntimeError:
        reporter = reporter_class(request, *sys.exc_info())
        return reporter.get_traceback_text() + reporter.get_traceback_html()
    raise AssertionError("the hook should raise")


# The filters only redact when DEBUG is off, as in production.
@override_settings(DEBUG=False)
class TestCallbackErrorReports(SimpleTestCase):
    """The code and state must not reach an error report."""

    def setUp(self):
        # Made at run time, so the report's source context cannot hold them.
        self.code = f"code-{uuid.uuid4().hex}"
        self.state = f"state-{uuid.uuid4().hex}"
        self.uri = f"/stepup/callback?code={self.code}&state={self.state}&lang=sw"

    def _get_callback(self, filter_class):
        request = RequestFactory().get(self.uri, REQUEST_URI=self.uri, RAW_URI=self.uri)
        request.exception_reporter_filter = filter_class()
        return request

    def test_django_default_report_shows_the_query(self):
        """The leak the reporter and filter exist for."""
        request = self._get_callback(SafeExceptionReporterFilter)

        report = _rendered_report(request, ExceptionReporter)

        self.assertIn(self.code, report)
        self.assertIn(self.state, report)

    def test_a_get_callback_report_hides_the_code_and_state(self):
        """The URL, the GET parameters, the query in META and the request in
        each frame are all redacted. Other parameters stay."""
        request = self._get_callback(CallbackExceptionReporterFilter)

        report = _rendered_report(request, CallbackExceptionReporter)

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)
        self.assertIn("lang=sw", report)
        self.assertIn(SafeExceptionReporterFilter.cleansed_substitute, report)

    def test_a_drf_request_in_a_frame_is_redacted(self):
        """The callback viewsets pass a DRF ``Request``, whose repr shows the
        full query."""
        request = self._get_callback(CallbackExceptionReporterFilter)
        self.assertIn(self.code, repr(Request(request)))

        report = _rendered_report(
            request, CallbackExceptionReporter, hook_argument=Request(request)
        )

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)

    def test_a_request_inside_a_frame_container_is_redacted(self):
        """DRF's exception handler keeps the request in a context dict."""
        request = self._get_callback(CallbackExceptionReporterFilter)
        context = {"view": None, "request": Request(request)}
        self.assertIn(self.code, repr(context))

        report = _rendered_report(
            request, CallbackExceptionReporter, hook_argument=context
        )

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)

    def test_a_form_post_callback_report_hides_the_code_and_state(self):
        request = RequestFactory().post(
            "/stepup/callback", {"code": self.code, "state": self.state}
        )
        request.exception_reporter_filter = CallbackExceptionReporterFilter()

        report = _rendered_report(request, CallbackExceptionReporter)

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)
