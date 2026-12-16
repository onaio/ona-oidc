"""Tests for module oidc.stepup_settings"""

from django.core.cache import cache
from django.test import TestCase, override_settings

from oidc.stepup_settings import is_loopback_host, server_problems, step_up_problems
from tests.check_fixtures import _LOCMEM, _with_step_up
from tests.stepup_fixtures import KEYCLOAK


def _with_server(**overrides):
    """The step-up server with ``overrides`` on its login settings."""
    return {"kc": {**KEYCLOAK, **overrides}}


def _case(servers=None, **other):
    """``override_settings`` arguments for one row of the table below."""
    return {
        "OPENID_CONNECT_AUTH_SERVERS": servers or _with_step_up(),
        "CACHES": _LOCMEM,
        **other,
    }


class TestServerSettings(TestCase):
    """Tests for function step_up_problems with a server of the wrong type"""

    def test_a_server_that_is_not_a_dict_has_no_step_up_block(self):
        """A server value of the wrong type is read as an empty server."""
        for value in ("kc", ["kc"], 5):
            with (
                self.subTest(value=value),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": value}),
            ):
                self.assertIn("there is no STEP_UP block", step_up_problems("kc"))


class TestOneRuleList(TestCase):
    """``step_up_problems`` is the one list of rules for a step-up server."""

    def setUp(self):
        cache.clear()

    def test_the_client_secret_is_not_in_the_problem(self):
        """The check prints its errors, and the builder raises with them."""
        secret = "s3cr3t-value"
        for value in (f"{secret}\n", f"{secret}\u00e9"):
            with (
                self.subTest(value=ascii(value)),
                override_settings(**_case(_with_server(CLIENT_SECRET=value))),
            ):
                problems = step_up_problems("kc")

                self.assertEqual(len(problems), 1)
                self.assertIn("CLIENT_SECRET", problems[0])
                self.assertNotIn(secret, problems[0])

    def test_a_client_secret_of_visible_ascii_with_inner_spaces_is_accepted(self):
        """RFC 6749 Appendix A.2 allows each character from %x20 to %x7E.
        The positive half of the CLIENT_SECRET rows."""
        secret = "a~b c!" + "".join(chr(code) for code in range(0x21, 0x7F))
        with override_settings(**_case(_with_server(CLIENT_SECRET=secret))):
            self.assertEqual(step_up_problems("kc"), [])

    def test_a_requests_timeout_up_to_five_minutes_is_accepted(self):
        """The positive half of the REQUESTS_TIMEOUT rows."""
        for timeout in (300, 2.5, (5, 300)):
            with (
                self.subTest(timeout=timeout),
                override_settings(**_case(_with_server(REQUESTS_TIMEOUT=timeout))),
            ):
                self.assertEqual(step_up_problems("kc"), [])

    def test_a_claim_map_that_is_not_a_dict_is_one_problem(self):
        """The subject binding is unresolved with such a map, but the map is
        the one bad setting."""
        viewset_config = {"MAP_CLAIM_TO_MODEL": [["upn", "email"]]}
        with override_settings(**_case(OPENID_CONNECT_VIEWSET_CONFIG=viewset_config)):
            self.assertEqual(
                step_up_problems("kc"),
                ["OPENID_CONNECT_VIEWSET_CONFIG['MAP_CLAIM_TO_MODEL'] must be a dict"],
            )


class TestServerName(TestCase):
    """The state stores the server name, so a step-up server needs a name
    that is text and not blank."""

    def setUp(self):
        cache.clear()

    def test_a_bad_name_is_a_problem_of_that_server_only(self):
        """Another server's bad name must not stop a valid server."""
        for name in (5, "  "):
            servers = {**_with_step_up(), name: KEYCLOAK}
            with self.subTest(name=name), override_settings(**_case(servers)):
                self.assertEqual(step_up_problems("kc"), [])
                problems = server_problems(name)

                self.assertEqual(len(problems), 1)
                self.assertIn("must have a name that is text", problems[0])


class TestProviderEndpointScheme(TestCase):
    """The token request carries the code, the PKCE verifier and the client
    secret, and the JWKS keys verify the ID token. So each provider endpoint
    must use https, except on a loopback host."""

    def setUp(self):
        cache.clear()

    def _assert_http_is_refused(self, key):
        url = KEYCLOAK[key].replace("https://", "http://", 1)
        with override_settings(**_case(_with_server(**{key: url}))):
            problems = step_up_problems("kc")

        self.assertEqual(len(problems), 1)
        self.assertIn(key, problems[0])
        self.assertIn("https", problems[0])

    def test_an_http_authorization_endpoint_is_refused(self):
        """The popup would send the user to the provider in clear text."""
        self._assert_http_is_refused("AUTHORIZATION_ENDPOINT")

    def test_an_http_token_endpoint_is_refused(self):
        """The token request carries the code and the client secret."""
        self._assert_http_is_refused("TOKEN_ENDPOINT")

    def test_an_http_jwks_endpoint_is_refused(self):
        """A key read in clear text could be swapped on the way."""
        self._assert_http_is_refused("JWKS_ENDPOINT")

    def test_an_http_endpoint_on_a_loopback_host_is_accepted(self):
        """A local test provider has no certificate."""
        for host in ("localhost", "127.0.0.1", "127.8.9.10:8080", "[::1]:8080"):
            endpoints = {
                key: KEYCLOAK[key].replace("https://kc.example", f"http://{host}")
                for key in ("AUTHORIZATION_ENDPOINT", "TOKEN_ENDPOINT", "JWKS_ENDPOINT")
            }
            with (
                self.subTest(host=host),
                override_settings(**_case(_with_server(**endpoints))),
            ):
                self.assertEqual(step_up_problems("kc"), [])

    def test_an_http_endpoint_on_a_host_that_only_starts_like_loopback_is_refused(
        self,
    ):
        """Only the host itself counts, not a name that starts the same."""
        for host in (
            "localhost.example",
            "127.0.0.1.example",
            "10.0.0.5",
            "[::ffff:127.0.0.1]",
        ):
            url = f"http://{host}/realms/r/token"
            with (
                self.subTest(host=host),
                override_settings(**_case(_with_server(TOKEN_ENDPOINT=url))),
            ):
                self.assertEqual(len(step_up_problems("kc")), 1)


class TestLoopbackHost(TestCase):
    """Tests for function is_loopback_host"""

    def test_localhost_and_the_loopback_networks_are_loopback(self):
        """``localhost``, ``127.0.0.0/8`` and ``::1`` are loopback."""
        for host in ("localhost", "127.0.0.1", "127.8.9.10", "::1"):
            with self.subTest(host=host):
                self.assertTrue(is_loopback_host(host))

    def test_an_ipv4_mapped_loopback_address_is_not_loopback(self):
        """Python 3.11 and 3.12 disagree on these, so the rule refuses them
        on every version."""
        for host in ("::ffff:127.0.0.1", "::ffff:7f00:1"):
            with self.subTest(host=host):
                self.assertFalse(is_loopback_host(host))

    def test_other_hosts_are_not_loopback(self):
        """A name or address outside the loopback networks is refused."""
        for host in (None, "", "localhost.example", "10.0.0.5", "::2", "0.0.0.0"):
            with self.subTest(host=host):
                self.assertFalse(is_loopback_host(host))
