"""Tests for module oidc.checks: request mode and checks over all servers"""

from django.conf import global_settings, settings
from django.core.checks import run_checks
from django.test import SimpleTestCase, TestCase, override_settings

from oidc.checks import (
    check_request_mode,
    check_step_up_accepts_no_auth_time,
    check_step_up_configuration,
    check_step_up_demands_fresh_authentication,
    check_step_up_email_is_verified,
    check_step_up_grants_use_a_shared_cache,
    check_step_up_subject_field_exists,
    check_step_up_subject_is_not_a_username,
)
from tests.stepup_fixtures import KEYCLOAK

BODY_MODE_SERVERS = {
    "modern": {"REQUEST_MODE": "form_post"},
    "default": {},
}
MIXED_MODE_SERVERS = {
    "legacy": {"REQUEST_MODE": "query"},
    "partner": {"REQUEST_MODE": "query"},
    **BODY_MODE_SERVERS,
}


def request_mode_warnings():
    """Messages of the oidc.W003 warnings the configured settings raise"""
    return [m.msg for m in run_checks() if m.id == "oidc.W003"]


class RequestModeCheckTestCase(SimpleTestCase):
    """Tests for the REQUEST_MODE system check"""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=MIXED_MODE_SERVERS)
    def test_query_request_mode_warns(self):
        """Each auth server in query mode gets a warning"""
        warnings = request_mode_warnings()

        self.assertEqual(len(warnings), 2)
        self.assertIn("legacy", warnings[0])
        self.assertIn("partner", warnings[1])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "broken": "not a dict",
            "legacy": {"REQUEST_MODE": "query"},
        }
    )
    def test_a_server_that_is_not_a_dict_is_skipped(self):
        """A check that raises takes every other check down with it. The
        other servers are still checked."""
        warnings = check_request_mode(None)

        self.assertEqual([w.id for w in warnings], ["oidc.W003"])
        self.assertIn("legacy", warnings[0].msg)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=None)
    def test_unset_auth_servers_do_not_crash_checks(self):
        """An unset auth server setting raises no warning and no error"""
        self.assertEqual(request_mode_warnings(), [])


class TestChecksSurviveBadServers(TestCase):
    """A check that raises takes every other check down with it."""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": "not a dict"})
    def test_a_server_that_is_not_a_dict_does_not_crash_the_checks(self):
        """Each check skips the server."""
        self.assertEqual(check_request_mode(None), [])
        self.assertEqual(check_step_up_configuration(), [])
        self.assertEqual(check_step_up_demands_fresh_authentication(), [])
        self.assertEqual(check_step_up_grants_use_a_shared_cache(), [])
        self.assertEqual(check_step_up_subject_field_exists(), [])
        self.assertEqual(check_step_up_email_is_verified(), [])
        self.assertEqual(check_step_up_subject_is_not_a_username(), [])
        self.assertEqual(check_step_up_accepts_no_auth_time(), [])

    def test_a_server_name_that_is_not_text_does_not_crash_the_checks(self):
        """Python cannot sort an int with text or join an int. The messages
        of each check name both servers, so the check still ran on them. The cases are
        two, because an email binding and a username binding fire different
        checks."""
        by_email = {
            **KEYCLOAK,
            "STEP_UP": {
                **KEYCLOAK["STEP_UP"],
                "CLAIM": "",
                "MAX_AGE": 600,
                "REQUIRE_AUTH_TIME": False,
                "REQUIRE_VERIFIED_EMAIL": False,
            },
        }
        by_username = {
            **KEYCLOAK,
            "STEP_UP": {
                **KEYCLOAK["STEP_UP"],
                "SUBJECT_CLAIM": "preferred_username",
                "SUBJECT_FIELD": "nickname",
            },
        }
        for server, expected in (
            (by_email, {"oidc.E003", "oidc.W001", "oidc.W006", "oidc.W009"}),
            (by_username, {"oidc.W005", "oidc.W007"}),
        ):
            with (
                self.subTest(expected=expected),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS={1: server, "kc": server}
                ),
            ):
                messages = [m for m in run_checks() if m.id in expected]

                self.assertEqual({m.id for m in messages}, expected)
                for check_id in expected:
                    text = " ".join(m.msg for m in messages if m.id == check_id)
                    self.assertRegex(text, r"\b1\b")
                    self.assertIn("kc", text)

    def test_a_warning_names_the_servers_in_the_order_of_their_names(self):
        """The names are sorted as text, so an int name sorts with the
        others and the warning does not change with the order of the
        settings."""
        server = {
            **KEYCLOAK,
            "STEP_UP": {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": False},
        }
        servers = {"kc": server, 1: server}
        self.assertEqual(list(servers), ["kc", 1])

        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            warnings = check_step_up_accepts_no_auth_time()

        self.assertEqual(len(warnings), 1)
        self.assertIn("for: 1, kc.", warnings[0].msg)


def _oidc_message_ids():
    """The ids of the oidc messages that all registered checks give"""
    return sorted(m.id for m in run_checks() if (m.id or "").startswith("oidc."))


class TestChecksWithoutStepUp(SimpleTestCase):
    """An upgrade that adds no STEP_UP block must give no new message."""

    def test_the_test_settings_give_no_oidc_message(self):
        """The test settings have auth servers and no STEP_UP block, with
        Django's error reporter and filter, a local-memory cache and no
        STEP_UP_POPUP_ORIGIN. A STEP_UP block makes oidc.W002, oidc.W004 and
        oidc.W008 fire on these settings. Thus the "no step-up" guard of
        each check keeps them silent."""
        servers = settings.OPENID_CONNECT_AUTH_SERVERS
        self.assertTrue(servers)
        self.assertFalse(any("STEP_UP" in server for server in servers.values()))
        for name in ("DEFAULT_EXCEPTION_REPORTER", "DEFAULT_EXCEPTION_REPORTER_FILTER"):
            self.assertEqual(getattr(settings, name), getattr(global_settings, name))
        self.assertFalse(hasattr(settings, "STEP_UP_POPUP_ORIGIN"))
        self.assertEqual(
            settings.CACHES["default"]["BACKEND"],
            "django.core.cache.backends.locmem.LocMemCache",
        )

        self.assertEqual(_oidc_message_ids(), [])

        with override_settings(OPENID_CONNECT_AUTH_SERVERS={**servers, "kc": KEYCLOAK}):
            with_step_up = set(_oidc_message_ids())
        self.assertLessEqual({"oidc.W002", "oidc.W004", "oidc.W008"}, with_step_up)
