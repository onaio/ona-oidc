"""Tests for module oidc.stepup_settings"""

from django.core.cache import cache
from django.test import TestCase, override_settings

from oidc.stepup_settings import server_problems, step_up_problems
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
    """The ``oidc.E003`` check and ``build_step_up_url`` read one list of
    rules. A server such as gunicorn runs no system checks, so the builder
    is the only guard at run time."""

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
