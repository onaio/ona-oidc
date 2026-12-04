"""Tests for module oidc.stepup_redirect"""

from django.conf import settings
from django.test import SimpleTestCase, override_settings

from oidc.checks import check_step_up_configuration
from oidc.stepup_redirect import redirect_uri_problem
from tests.stepup_fixtures import KEYCLOAK

LOGIN_ROUTE = {
    **KEYCLOAK["STEP_UP"],
    "REDIRECT_URI": "https://app.example/oidc/kc/callback/step-up",
}


class TestRedirectUriProblem(SimpleTestCase):
    """Tests for function redirect_uri_problem"""

    def test_a_path_that_the_login_route_serves_is_refused(self):
        """The positive half of the test below: with a URLconf, the route
        decides."""
        self.assertTrue(settings.ROOT_URLCONF)

        problem = redirect_uri_problem(LOGIN_ROUTE, KEYCLOAK)

        self.assertIn("login callback", problem)

    def test_a_project_without_a_urlconf_does_not_crash_the_check(self):
        """resolve() raises AttributeError when ROOT_URLCONF is not set.
        Such a project serves no login callback, so the route accepts the
        URI. The comparison with the login REDIRECT_URI still applies."""
        for value in (None, ""):
            with self.subTest(value=value), override_settings(ROOT_URLCONF=value):
                self.assertIsNone(redirect_uri_problem(LOGIN_ROUTE, KEYCLOAK))
        same_as_login = {**LOGIN_ROUTE, "REDIRECT_URI": KEYCLOAK["REDIRECT_URI"]}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": KEYCLOAK}):
            del settings.ROOT_URLCONF

            self.assertIsNone(redirect_uri_problem(LOGIN_ROUTE, KEYCLOAK))
            self.assertIn(
                "login callback", redirect_uri_problem(same_as_login, KEYCLOAK)
            )
            self.assertEqual(check_step_up_configuration(), [])
