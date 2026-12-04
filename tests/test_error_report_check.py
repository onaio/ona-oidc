"""Tests for the error report check in module oidc.checks"""

from django.test import SimpleTestCase, override_settings

from oidc.checks import check_step_up_error_reports_hide_the_callback
from oidc.error_reports import (
    CallbackExceptionReporter,
    CallbackExceptionReporterFilter,
)
from tests.stepup_fixtures import SERVERS

DJANGO_REPORTER = "django.views.debug.ExceptionReporter"
DJANGO_FILTER = "django.views.debug.SafeExceptionReporterFilter"
OIDC_REPORTER = "oidc.error_reports.CallbackExceptionReporter"
OIDC_FILTER = "oidc.error_reports.CallbackExceptionReporterFilter"


class ReporterSubclass(CallbackExceptionReporter):
    """An application's own reporter, built on the oidc one."""


class FilterSubclass(CallbackExceptionReporterFilter):
    """An application's own filter, built on the oidc one."""


def _warnings(reporter, reporter_filter):
    with override_settings(
        DEFAULT_EXCEPTION_REPORTER=reporter,
        DEFAULT_EXCEPTION_REPORTER_FILTER=reporter_filter,
    ):
        return check_step_up_error_reports_hide_the_callback()


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestErrorReportCheck(SimpleTestCase):
    """A step-up callback gets the code and the state in its query. Django's
    reporter and filter show the query in each error report."""

    def test_django_defaults_are_reported(self):
        """Django's own reporter and filter are the defaults."""
        [warning] = _warnings(DJANGO_REPORTER, DJANGO_FILTER)

        self.assertEqual(warning.id, "oidc.W008")
        self.assertIn("DEFAULT_EXCEPTION_REPORTER,", warning.msg)
        self.assertIn("DEFAULT_EXCEPTION_REPORTER_FILTER", warning.msg)
        self.assertIn(OIDC_REPORTER, warning.hint)
        self.assertIn(OIDC_FILTER, warning.hint)

    def test_each_setting_that_does_not_name_the_oidc_class_is_reported(self):
        """The reporter hides the URL and the GET parameters. The filter
        hides META, POST and the frame variables. Each needs the other."""
        for reporter, reporter_filter, named in (
            (OIDC_REPORTER, DJANGO_FILTER, "DEFAULT_EXCEPTION_REPORTER_FILTER."),
            (DJANGO_REPORTER, OIDC_FILTER, "DEFAULT_EXCEPTION_REPORTER."),
        ):
            with self.subTest(named=named):
                [warning] = _warnings(reporter, reporter_filter)

                self.assertEqual(warning.id, "oidc.W008")
                self.assertIn(f": {named}", warning.msg)

    def test_the_oidc_classes_are_silent(self):
        """Both settings name the oidc classes, so each report hides the
        callback."""
        self.assertEqual(_warnings(OIDC_REPORTER, OIDC_FILTER), [])

    def test_subclasses_of_the_oidc_classes_are_silent(self):
        """A subclass keeps the redaction, so an application can add its
        own changes."""
        self.assertEqual(
            _warnings(f"{__name__}.ReporterSubclass", f"{__name__}.FilterSubclass"),
            [],
        )

    def test_a_setting_that_does_not_import_is_a_warning(self):
        """Not an error that stops every other check."""
        for reporter in (
            "oidc.error_reports.MissingReporter",
            "no_such_module.Reporter",
            "not a dotted path",
            CallbackExceptionReporter,
            None,
        ):
            with self.subTest(reporter=reporter):
                [warning] = _warnings(reporter, OIDC_FILTER)

                self.assertEqual(warning.id, "oidc.W008")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"login-only": {"STEP_UP": {}}})
    def test_no_step_up_server_is_silent(self):
        """An empty STEP_UP block means step-up is off for that server."""
        self.assertEqual(_warnings(DJANGO_REPORTER, DJANGO_FILTER), [])
