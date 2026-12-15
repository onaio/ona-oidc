"""Tests for module oidc.stepup: settings and public names"""

import inspect
import re
import unittest

from django.test import TestCase
from django.test.utils import override_settings

from oidc import checks, error_reports, stepup, stepup_grants, stepup_viewsets, utils
from oidc.stepup import find_step_up_auth_server, step_up_config, step_up_redirect_uri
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


#: The names that onadata imports from this library, by module.
IMPORTED_BY_APPS = {
    stepup: (
        "build_step_up_url",
        "find_step_up_auth_server",
        "step_up_config",
        "subject_binding",
    ),
    stepup_grants: ("issue_grant", "spend_grant"),
    utils: ("CacheWriteFailed", "authenticate_sso"),
    checks: ("check_step_up_configuration",),
    stepup_viewsets: ("StepUpCallbackMixin",),
    error_reports: ("CallbackExceptionReporter", "CallbackExceptionReporterFilter"),
}


class TestPublicNames(unittest.TestCase):
    """README.md says that only the names it documents are public."""

    def test_the_exported_names_are_the_documented_names(self):
        """Each name in ``__all__`` of oidc.stepup is documented as
        ``oidc.stepup.<name>``, and each name documented so is in
        ``__all__``."""
        readme = README_PATH.read_text(encoding="utf-8")
        documented = set(re.findall(r"`oidc\.stepup\.([A-Za-z_]\w*)", readme))
        self.assertIn("build_step_up_url", documented)

        self.assertEqual(set(stepup.__all__), documented)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
    def test_each_name_that_apps_import_is_public_in_its_module(self):
        """onadata imports these names. Each is in its module, and the
        README documents it. The names in oidc.stepup are in ``__all__``."""
        readme = README_PATH.read_text(encoding="utf-8")
        for module, names in IMPORTED_BY_APPS.items():
            for name in names:
                with self.subTest(name=f"{module.__name__}.{name}"):
                    self.assertTrue(hasattr(module, name))
                    self.assertRegex(readme, rf"\b{re.escape(name)}\b")
        for name in IMPORTED_BY_APPS[stepup]:
            with self.subTest(name=f"oidc.stepup.__all__: {name}"):
                self.assertIn(name, stepup.__all__)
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
        signature = inspect.signature(StepUpCallbackMixin.step_up_auth_server)
        self.assertEqual(list(signature.parameters), ["self", "request"])
        self.assertIn("`step_up_auth_server(request)`", readme)
