"""Tests for module oidc.apps"""

from django.apps import apps
from django.core.checks import Tags, run_checks
from django.core.exceptions import ImproperlyConfigured
from django.test import TestCase
from django.test.utils import override_settings

from tests.check_fixtures import _LOCMEM, _with_step_up


class ReadyTestCase(TestCase):
    """Tests for method ready"""

    @override_settings(
        CACHES={"default": {"BACKEND": "django.core.cache.backends.dummy.DummyCache"}},
        OPENID_CONNECT_AUTH_SERVERS={"default": {"CLIENT_ID": "client"}},
    )
    def test_startup_fails_when_binding_cannot_be_stored(self):
        """Enforced binding on an unsupported cache stops startup."""
        with self.assertRaises(ImproperlyConfigured):
            apps.get_app_config("oidc").ready()

    @override_settings(
        CACHES={
            "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}
        },
        OPENID_CONNECT_AUTH_SERVERS={"default": {"CLIENT_ID": "client"}},
    )
    def test_startup_succeeds_on_a_supported_cache(self):
        """A supported cache starts without error."""
        apps.get_app_config("oidc").ready()


class TestChecksAreRegistered(TestCase):
    """A check that is not registered never runs."""

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(CLAIM="", MAX_AGE=600),
        CACHES=_LOCMEM,
    )
    def test_the_app_registers_its_step_up_checks(self):
        """Through run_checks, so removing a register call fails this test."""
        ids = {message.id for message in run_checks(tags=[Tags.security])}

        self.assertTrue({"oidc.E003", "oidc.W001", "oidc.W002", "oidc.W004"} <= ids)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(
            SUBJECT_FIELD="e_mail", REQUIRE_VERIFIED_EMAIL=False
        )
    )
    def test_the_app_registers_its_step_up_binding_checks(self):
        """Through run_checks, so removing a register call fails this test."""
        ids = {message.id for message in run_checks(tags=[Tags.security])}

        self.assertTrue({"oidc.W005", "oidc.W006"} <= ids)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(SUBJECT_CLAIM="preferred_username")
    )
    def test_the_app_registers_its_username_binding_check(self):
        """Through run_checks, so removing a register call fails this test."""
        ids = {message.id for message in run_checks(tags=[Tags.security])}

        self.assertIn("oidc.W007", ids)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            name: {**server, "ISSUER": ["https://a.example", "https://b.example"]}
            for name, server in _with_step_up().items()
        }
    )
    def test_the_app_registers_its_issuer_check(self):
        """Through run_checks, so removing a register call fails this test."""
        ids = {message.id for message in run_checks(tags=[Tags.security])}

        self.assertIn("oidc.W013", ids)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(),
        DEFAULT_EXCEPTION_REPORTER="django.views.debug.ExceptionReporter",
    )
    def test_the_app_registers_its_error_report_check(self):
        """Through run_checks, so removing a register call fails this test."""
        ids = {message.id for message in run_checks(tags=[Tags.security])}

        self.assertIn("oidc.W008", ids)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(REQUIRE_AUTH_TIME=False)
    )
    def test_the_app_registers_its_auth_time_opt_out_check(self):
        """Through run_checks, so removing a register call fails this test."""
        ids = {message.id for message in run_checks(tags=[Tags.security])}

        self.assertIn("oidc.W009", ids)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(REQUIRE_AUTH_TIM=False)
    )
    def test_the_app_registers_its_unknown_key_check(self):
        """Through run_checks, so removing a register call fails this test."""
        ids = {message.id for message in run_checks(tags=[Tags.security])}

        self.assertIn("oidc.W010", ids)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **_with_step_up()["kc"],
                "TOKEN_ENDPOINT": "http://kc.example/realms/r/token",
            }
        }
    )
    def test_the_app_registers_its_plain_http_check(self):
        """Through run_checks, so removing a register call fails this test."""
        ids = {message.id for message in run_checks(tags=[Tags.security])}

        self.assertIn("oidc.W011", ids)
