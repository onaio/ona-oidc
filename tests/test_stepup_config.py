"""Tests for module oidc.stepup: settings and public names"""

import inspect
import re
import unittest

from django.test import TestCase
from django.test.utils import override_settings

from oidc import checks, stepup, utils
from oidc.stepup import (
    find_step_up_auth_server,
    parse_levels,
    seconds_setting,
    step_up_config,
    step_up_redirect_uri,
)
from oidc.stepup_viewsets import StepUpCallbackMixin
from tests.stepup_fixtures import KEYCLOAK, README_PATH, SERVERS, _with_redirect_uri


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestFindStepUpAuthServer(TestCase):
    """Tests for function find_step_up_auth_server"""

    def test_it_picks_the_server_carrying_a_step_up_block(self):
        """A server with an empty STEP_UP block is skipped."""
        self.assertEqual(find_step_up_auth_server(), "kc")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"list": ["x"], "none": None, "kc": KEYCLOAK}
    )
    def test_a_server_that_is_not_a_dict_is_skipped(self):
        """The callback calls this when the state names no server, so an
        error here would answer with a server error after the factor."""
        self.assertEqual(find_step_up_auth_server(), "kc")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=["kc"])
    def test_servers_that_are_not_a_dict_give_none(self):
        """As no step-up server does."""
        self.assertIsNone(find_step_up_auth_server())

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"a": {"CLIENT_ID": "x"}})
    def test_it_reports_none_when_no_server_is_configured_for_step_up(self):
        """No STEP_UP block anywhere means no step-up server."""
        self.assertIsNone(find_step_up_auth_server())


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestStepUpConfig(TestCase):
    """Tests for function step_up_config"""

    def test_it_returns_the_server_step_up_block(self):
        """The block is returned as configured."""
        self.assertEqual(step_up_config("kc"), KEYCLOAK["STEP_UP"])

    def test_a_server_without_step_up_gives_an_empty_block(self):
        """Callers read keys from the result without checking for None."""
        self.assertEqual(step_up_config("login-only"), {})
        self.assertEqual(step_up_config("unknown"), {})

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": {"STEP_UP": None}})
    def test_a_none_block_gives_an_empty_block(self):
        """``STEP_UP: None`` means no step-up, as a missing block does."""
        self.assertEqual(step_up_config("kc"), {})


class TestStepUpRedirectUri(TestCase):
    """Tests for function step_up_redirect_uri"""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
    def test_it_returns_the_step_up_callback_not_the_login_one(self):
        """The login callback cannot redeem a step-up state."""
        uri = step_up_redirect_uri("kc")

        self.assertEqual(uri, KEYCLOAK["STEP_UP"]["REDIRECT_URI"])
        self.assertNotEqual(uri, KEYCLOAK["REDIRECT_URI"])

    def test_a_missing_or_unusable_uri_gives_none(self):
        """None makes build_step_up_url refuse before the user is sent away."""
        for uri in (None, "", "   ", True, ["https://app.example/cb"]):
            with (
                self.subTest(uri=uri),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=_with_redirect_uri(uri)),
            ):
                self.assertIsNone(step_up_redirect_uri("kc"))


class TestParseLevels(TestCase):
    """Tests for function parse_levels"""

    def test_a_list_keeps_its_order_and_ints_become_text(self):
        """Providers send levels back as text, so ``2`` must compare as "2"."""
        self.assertEqual(parse_levels(["gold", 2]), ("gold", "2"))

    def test_a_set_is_sorted(self):
        """Every process then sends ``acr_values`` in the same order."""
        self.assertEqual(parse_levels({"silver", "gold"}), ("gold", "silver"))

    def test_values_that_are_not_levels_raise(self):
        """Each problem raises, so the system check can name it."""
        for value in ("gold", 2, None, [], ["gold", ""], ["a b"], [True], [1.5]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_levels(value)


class TestSecondsSetting(TestCase):
    """Tests for function seconds_setting"""

    def test_an_unset_value_gives_the_default(self):
        """Missing, None and ``""`` all mean the default."""
        for config in ({}, {"T": None}, {"T": ""}):
            with self.subTest(config=config):
                self.assertEqual(seconds_setting(config, "T", 300), 300)

    def test_ints_and_digit_text_are_read_as_seconds(self):
        """Settings that come from the environment are text."""
        self.assertEqual(seconds_setting({"T": 60}, "T", 300), 60)
        self.assertEqual(seconds_setting({"T": "60"}, "T", 300), 60)

    def test_a_bad_value_gives_none_not_the_default(self):
        """None lets the system check report a value that is set but wrong."""
        for value in (0, -1, "1.5", True, 86401, " 60"):
            with self.subTest(value=value):
                self.assertIsNone(seconds_setting({"T": value}, "T", 300))

    def test_the_minimum_can_allow_zero(self):
        """``MAX_AGE`` is 0 by default."""
        self.assertEqual(seconds_setting({"T": 0}, "T", 300, minimum=0), 0)


class TestPublicNames(unittest.TestCase):
    """README.md says that only the names it documents are public."""

    def test_each_exported_name_is_in_the_readme(self):
        """A name in ``__all__`` that the README does not document would be
        public in one place and not in the other."""
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertIn("build_step_up_url", stepup.__all__)

        for name in stepup.__all__:
            with self.subTest(name=name):
                self.assertRegex(readme, rf"\b{re.escape(name)}\b")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
    def test_each_name_that_apps_import_is_public_in_its_module(self):
        """Apps import these names. The README documents each one with the
        module that it is in, and the two in oidc.stepup are in
        ``__all__``."""
        readme = README_PATH.read_text(encoding="utf-8")
        for module, name in (
            (stepup, "find_step_up_auth_server"),
            (stepup, "step_up_config"),
            (stepup, "verify_email_verified"),
            (stepup, "CacheWriteFailed"),
            (utils, "CacheWriteFailed"),
            (checks, "check_step_up_configuration"),
        ):
            with self.subTest(name=f"{module.__name__}.{name}"):
                self.assertTrue(hasattr(module, name))
                self.assertIn(f"`{module.__name__}.{name}", readme)
        self.assertIn("find_step_up_auth_server", stepup.__all__)
        self.assertIn("step_up_config", stepup.__all__)
        self.assertIs(stepup.CacheWriteFailed, utils.CacheWriteFailed)
        self.assertEqual(stepup.find_step_up_auth_server(), "kc")
        self.assertEqual(stepup.step_up_config("kc"), KEYCLOAK["STEP_UP"])
        self.assertEqual(stepup.step_up_config("unknown"), {})

    def test_the_documented_mixin_methods_and_parameters_exist(self):
        """Apps call these methods of StepUpCallbackMixin, and pass the
        auth server to the two that complete a flow."""
        readme = README_PATH.read_text(encoding="utf-8")
        for method in (
            "complete_step_up",
            "step_up_popup_callback",
            "step_up_popup_response",
            "step_up_auth_server",
        ):
            with self.subTest(method=method):
                self.assertTrue(callable(getattr(StepUpCallbackMixin, method)))
                self.assertRegex(readme, rf"`{method}\(")
        for method in ("complete_step_up", "step_up_popup_callback"):
            with self.subTest(method=method):
                signature = inspect.signature(getattr(StepUpCallbackMixin, method))
                self.assertIsNone(signature.parameters["auth_server"].default)
                self.assertRegex(readme, rf"`{method}\([^`]*auth_server=None\)`")
