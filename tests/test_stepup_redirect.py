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

    def test_a_server_with_no_login_redirect_uri_is_checked(self):
        """The login REDIRECT_URI is optional. Without it, only the route
        decides."""
        server = {k: v for k, v in KEYCLOAK.items() if k != "REDIRECT_URI"}
        step_up = {**LOGIN_ROUTE, "REDIRECT_URI": "https://app.example/step-up"}

        self.assertIsNone(redirect_uri_problem(step_up, server))
        self.assertIn("login callback", redirect_uri_problem(LOGIN_ROUTE, server))

    def test_the_login_redirect_uri_of_another_server_is_refused(self):
        """A server can name a login callback on a custom route. Another
        server's step-up cannot use it."""
        other = {**KEYCLOAK, "REDIRECT_URI": "https://app.example/custom/cb"}
        step_up = {**LOGIN_ROUTE, "REDIRECT_URI": "https://app.example/custom/cb"}
        servers = {"kc": KEYCLOAK, "other": other}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertIn("login callback", redirect_uri_problem(step_up, KEYCLOAK))
        with override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": KEYCLOAK}):
            self.assertIsNone(redirect_uri_problem(step_up, KEYCLOAK))

    def test_an_encoded_form_of_another_login_redirect_uri_is_refused(self):
        """A browser decodes ``%63`` and a provider can join ``//``. The
        compare with a login REDIRECT_URI must see the same path."""
        other = {**KEYCLOAK, "REDIRECT_URI": "https://login.example/oidc/cb"}
        servers = {"kc": KEYCLOAK, "other": other}
        for path in ("/oidc/cb", "/oidc/%63b", "/oidc//cb", "//oidc/cb"):
            step_up = {**LOGIN_ROUTE, "REDIRECT_URI": f"https://login.example{path}"}
            with (
                self.subTest(path=path),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertIn(
                    "login callback", redirect_uri_problem(step_up, KEYCLOAK) or ""
                )
        unrelated = {**LOGIN_ROUTE, "REDIRECT_URI": "https://login.example/oidc/cc"}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertIsNone(redirect_uri_problem(unrelated, KEYCLOAK))

    def test_another_spelling_of_a_login_redirect_uri_host_is_refused(self):
        """A browser sends a Unicode host as its Punycode form, and reads
        each spelling of an IPv6 address as one address."""
        for login, step_up in (
            ("https://bücher.example/cb", "https://xn--bcher-kva.example/cb"),
            ("https://xn--bcher-kva.example/cb", "https://BÜCHER.example/cb"),
            ("https://[2001:db8::1]/cb", "https://[2001:DB8:0:0:0:0:0:1]/cb"),
            ("https://[2001:db8:0::0:1]/cb", "https://[2001:db8::1]:443/cb"),
        ):
            servers = {"kc": KEYCLOAK, "other": {**KEYCLOAK, "REDIRECT_URI": login}}
            block = {**LOGIN_ROUTE, "REDIRECT_URI": step_up}
            with (
                self.subTest(login=login, step_up=step_up),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertIn(
                    "login callback", redirect_uri_problem(block, KEYCLOAK) or ""
                )

    def test_a_host_that_cannot_be_encoded_is_not_a_login_redirect_uri(self):
        """The idna codec refuses a label longer than 63 characters. Such a
        step-up host is refused as a host that is not valid, and such a
        login host matches no step-up URI."""
        long_host = f"https://{'a' * 64}.example/cb"
        servers = {"kc": KEYCLOAK, "other": {**KEYCLOAK, "REDIRECT_URI": long_host}}
        refused = {**LOGIN_ROUTE, "REDIRECT_URI": long_host}
        accepted = {**LOGIN_ROUTE, "REDIRECT_URI": "https://app.example/cb"}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertIn("valid host", redirect_uri_problem(refused, KEYCLOAK))
            self.assertIsNone(redirect_uri_problem(accepted, KEYCLOAK))

    def test_a_run_of_slashes_to_the_login_route_is_refused(self):
        """A proxy such as nginx joins runs of slashes, so these paths
        reach the login callback."""
        for path, prefix in (
            ("//oidc/kc/callback/step-up", None),
            ("/oidc//kc//callback/step-up", None),
            ("/sub//oidc/kc/callback/step-up", "/sub"),
            ("/sub/oidc/kc/callback/step-up", "sub"),
            ("/oidc/kc/%63allback/step-up", None),
        ):
            block = {**LOGIN_ROUTE, "REDIRECT_URI": f"https://app.example{path}"}
            with (
                self.subTest(path=path, prefix=prefix),
                override_settings(FORCE_SCRIPT_NAME=prefix),
            ):
                self.assertIn(
                    "login callback", redirect_uri_problem(block, KEYCLOAK) or ""
                )

    @override_settings(ROOT_URLCONF="tests.urls_slash")
    def test_a_path_that_append_slash_sends_to_the_login_route_is_refused(self):
        """CommonMiddleware redirects ``/sso/callback`` to the login route,
        with the code and the state in the URL."""
        step_up = {**LOGIN_ROUTE, "REDIRECT_URI": "https://app.example/sso/callback"}
        with override_settings(APPEND_SLASH=True):
            self.assertIn("login callback", redirect_uri_problem(step_up, KEYCLOAK))
        with override_settings(APPEND_SLASH=False):
            self.assertIsNone(redirect_uri_problem(step_up, KEYCLOAK))

    @override_settings(ROOT_URLCONF="tests.urls_renamed")
    def test_the_login_callback_view_on_a_route_of_another_name_is_refused(self):
        """A project can mount the login callback under its own route name
        and set no login REDIRECT_URI. The view and its action decide."""
        server = {k: v for k, v in KEYCLOAK.items() if k != "REDIRECT_URI"}
        callback = {**LOGIN_ROUTE, "REDIRECT_URI": "https://app.example/sso/kc/done"}
        login = {**LOGIN_ROUTE, "REDIRECT_URI": "https://app.example/sso/kc/start"}

        self.assertIn("login callback", redirect_uri_problem(callback, server) or "")
        self.assertIsNone(redirect_uri_problem(login, server))

    def test_a_dot_segment_in_the_path_is_refused(self):
        """A browser removes ``.`` and ``..`` segments, also when encoded, so
        the provider's redirect would reach another path, such as the login
        callback. A dot inside a segment is a normal name."""
        for path, refused in (
            ("/oidc/kc/./callback", True),
            ("/oidc/kc/x/../callback", True),
            ("/oidc/kc/%2E/callback", True),
            ("/oidc/kc/%2e%2E/kc/callback", True),
            ("/step-up/..", True),
            ("/step.up/callback", False),
            ("/step-up/.well/x", False),
            ("/step-up/.../x", False),
        ):
            block = {**LOGIN_ROUTE, "REDIRECT_URI": f"https://app.example{path}"}
            with self.subTest(path=path):
                problem = redirect_uri_problem(block, KEYCLOAK)

                if refused:
                    self.assertIn("dot segment", problem or "")
                else:
                    self.assertIsNone(problem)

    def test_a_literal_backslash_in_the_path_is_refused(self):
        """A browser reads a backslash as a slash, so ``\\..`` would act as a
        dot segment. The URL rule refuses a literal backslash first."""
        for path in ("/x\\..\\oidc\\kc\\callback", "/step-up\\callback"):
            block = {**LOGIN_ROUTE, "REDIRECT_URI": f"https://app.example{path}"}
            with self.subTest(path=path):
                problem = redirect_uri_problem(block, KEYCLOAK)

                self.assertIn("absolute http or https URL", problem or "")

    def test_a_query_with_an_oauth_response_name_is_refused(self):
        """A provider adds its response to the callback query. A configured
        query with the same name gives the callback two values. Other names
        are allowed."""
        for query, refused in (
            ("code=1", True),
            ("state=x", True),
            ("lang=sw&error=x", True),
            ("iss", True),
            ("session_state=x", True),
            ("lang=sw", False),
            ("tenant=a&code_hint=b", False),
        ):
            uri = f"https://app.example/step-up?{query}"
            block = {**LOGIN_ROUTE, "REDIRECT_URI": uri}
            with self.subTest(query=query):
                problem = redirect_uri_problem(block, KEYCLOAK)

                if refused:
                    self.assertIn("OAuth response", problem or "")
                else:
                    self.assertIsNone(problem)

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
