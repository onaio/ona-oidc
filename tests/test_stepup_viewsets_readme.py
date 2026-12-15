"""Tests for module oidc.stepup_viewsets: the README example"""

import ast
import json
import re
import textwrap
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.core.cache import cache
from django.test import RequestFactory, TestCase
from django.test.utils import override_settings

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from oidc.stepup import step_up_state_auth_server
from oidc.stepup_grants import spend_grant
from oidc.utils import CacheWriteFailed, new_token
from tests import readme_views
from tests.readme_views import StepUpCallback, start_step_up
from tests.stepup_fixtures import (
    KEYCLOAK,
    README_PATH,
    README_STEP_UP,
    SERVERS,
    flow_nonce,
    next_second,
)

# README.md starts the flow against "keycloak", with its STEP_UP block.
README_SERVERS = {**SERVERS, "keycloak": {**KEYCLOAK, "STEP_UP": README_STEP_UP}}


@override_settings(
    OPENID_CONNECT_AUTH_SERVERS=README_SERVERS,
    STEP_UP_POPUP_ORIGIN="https://app.example",
)
class TestReadmeCallback(TestCase):
    """The start and the callback that README.md shows, copied in
    tests/readme_views.py"""

    def setUp(self):
        cache.clear()

    @staticmethod
    def _start(session, pk=1, action="reveal-key"):
        request = SimpleNamespace(user=SimpleNamespace(pk=pk), session=session)
        _url, state = start_step_up(request, action)
        return state

    @staticmethod
    def _callback(state, session, pk=1, without=(), method="get"):
        """The callback response, and the mock of the token request. The
        token has no claim that ``without`` names."""
        request = getattr(RequestFactory(), method)(
            "/stepup/callback", {"code": "code", "state": state}
        )
        request.user = SimpleNamespace(pk=pk, email="ana@example.org")
        request.session = session
        claims = {
            "acr": "gold",
            "auth_time": next_second(),
            "email": "ana@example.org",
            "email_verified": True,
            "nonce": flow_nonce(state),
        }
        claims = {name: value for name, value in claims.items() if name not in without}
        with (
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
                return_value={"id_token": "t"},
            ) as exchange,
            patch(
                "oidc.stepup.OpenIDClient.verify_and_decode_id_token",
                return_value=claims,
            ),
        ):
            return StepUpCallback.as_view()(request), exchange

    @staticmethod
    def _grant(response):
        sent = re.search(r'"grant": "([^"]+)"', response.content.decode())
        return sent.group(1) if sent else None

    def test_the_fixture_is_the_readme_step_up_block(self):
        """The tests in this class run the STEP_UP block that README.md
        shows, so a change to one only must fail here."""
        readme = README_PATH.read_text(encoding="utf-8")
        opening = '```python\nOPENID_CONNECT_AUTH_SERVERS = {\n    "keycloak": {\n'
        self.assertEqual(readme.count(opening), 1)
        start = readme.index(opening) + len("```python\n")
        block = ast.parse(readme[start : readme.index("\n```", start)])
        assigned = {
            node.targets[0].id: ast.literal_eval(node.value) for node in block.body
        }

        self.assertEqual(
            assigned["OPENID_CONNECT_AUTH_SERVERS"]["keycloak"]["STEP_UP"],
            README_STEP_UP,
        )

    def test_a_token_with_no_auth_time_is_refused(self):
        """The README block does not set REQUIRE_AUTH_TIME. The default
        refuses a token with no auth_time, and issues no grant."""
        session = {}
        state = self._start(session)

        response, exchange = self._callback(state, session, without=("auth_time",))

        exchange.assert_called_once()
        self.assertIn('"error": "auth_time_absent"', response.content.decode())
        self.assertIsNone(self._grant(response))

    def test_the_readme_shows_this_code(self):
        """The README block is the module without its docstring. A change
        to one only would test code that the README does not show."""
        readme = README_PATH.read_text(encoding="utf-8")
        opening = "```python\nimport secrets\n"
        self.assertEqual(readme.count(opening), 1)
        start = readme.index(opening) + len("```python\n")
        shown = readme[start : readme.index("\n```", start) + 1]
        module = Path(readme_views.__file__).read_text(encoding="utf-8")
        docstring = f'"""{readme_views.__doc__}"""\n\n'
        self.assertTrue(module.startswith(docstring))

        self.assertEqual(shown, module[len(docstring) :])

    def test_the_readme_issuer_example_binds_the_issuer(self):
        """The README override for a list of issuers. It refuses another
        issuer and a user without the field, and otherwise keeps the
        default subject, whatever the binding."""
        readme = README_PATH.read_text(encoding="utf-8")
        opening = "   ```python\n   def expected_subject("
        self.assertEqual(readme.count(opening), 1)
        start = readme.index(opening) + len("   ```python\n")
        source = textwrap.dedent(readme[start : readme.index("\n   ```", start)])
        # super() needs a class body, as in an application's view.
        body = "class IssuerBound(StepUpCallback):\n" + textwrap.indent(source, "    ")
        namespace = {"StepUpCallback": StepUpCallback}
        exec(body, namespace)  # nosec B102 - the README example, from this repository
        view = namespace["IssuerBound"]()
        config = {"CLAIM": "acr", "SATISFIED_BY": ["gold"]}
        user = SimpleNamespace(email="a@example.org", oidc_issuer="https://a")

        def expected(iss, request_user=user):
            request = SimpleNamespace(user=request_user)
            return view.expected_subject(request, {"iss": iss}, config)

        self.assertEqual(expected("https://a"), "a@example.org")
        self.assertIsNone(expected("https://b"))
        self.assertIsNone(expected("https://a", SimpleNamespace(email="a@x")))

    def test_each_link_to_a_section_finds_a_heading(self):
        """A renamed heading changes its anchor, and a link to the old
        anchor then goes nowhere. GitHub makes the anchor from the heading
        in lower case, with a hyphen for each space and with no other
        punctuation."""
        readme = README_PATH.read_text(encoding="utf-8")
        headings = re.findall(r"^#+ (.+)$", readme, re.MULTILINE)
        anchors = {
            re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
            for heading in headings
        }
        links = set(re.findall(r"\]\(#([^)]+)\)", readme))
        self.assertIn("add-a-step-up-callback", anchors)
        self.assertIn("add-a-step-up-callback", links)

        self.assertEqual(links - anchors, set())

    def test_it_issues_a_grant_for_the_user_and_the_action(self):
        """A copy of the example must complete. The inherited success hook
        raises NotImplementedError after the code exchange."""
        session = {}
        state = self._start(session)
        self.assertIsInstance(session.get("step_up_binding"), str)

        response, _exchange = self._callback(state, session)

        self.assertEqual(response.status_code, 200)
        grant = self._grant(response)
        self.assertIsNotNone(grant, response.content)
        self.assertFalse(spend_grant(1, "disable-2fa", grant))
        self.assertFalse(spend_grant(2, "reveal-key", grant))
        self.assertTrue(spend_grant(1, "reveal-key", grant))

    def test_a_token_signed_by_the_provider_key_issues_a_grant(self):
        """Only the token and JWKS HTTP responses are mocked. The client
        parses the token response, fetches the key and checks the signature,
        so the callback must verify the ID token that the provider sent."""
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = {**json.loads(RSAAlgorithm.to_jwk(key.public_key())), "kid": "k1"}
        session = {}
        state = self._start(session)
        now = int(time.time())
        id_token = jwt.encode(
            {
                "iss": KEYCLOAK["ISSUER"],
                "aud": KEYCLOAK["CLIENT_ID"],
                "sub": "ana",
                "iat": now,
                "exp": now + 300,
                "nonce": flow_nonce(state),
                "acr": "gold",
                "auth_time": next_second(),
                "email": "ana@example.org",
                "email_verified": True,
            },
            key,
            algorithm="RS256",
            headers={"kid": "k1"},
        )
        token_response = Mock(status_code=200)
        token_response.json.return_value = {
            "access_token": "not-an-id-token",
            "id_token": id_token,
            "token_type": "Bearer",
        }
        jwks_response = Mock(status_code=200)
        jwks_response.json.return_value = {"keys": [jwk]}
        request = RequestFactory().get(
            "/stepup/callback", {"code": "code", "state": state}
        )
        request.user = SimpleNamespace(pk=1, email="ana@example.org")
        request.session = session
        with (
            patch("oidc.client.requests.post", return_value=token_response) as post,
            patch("oidc.client.requests.get", return_value=jwks_response) as get,
        ):
            response = StepUpCallback.as_view()(request)

        self.assertEqual(response.status_code, 200)
        grant = self._grant(response)
        self.assertIsNotNone(grant, response.content)
        self.assertTrue(spend_grant(1, "reveal-key", grant))
        post.assert_called_once()
        get.assert_called_once()
        self.assertEqual(get.call_args.args[0], KEYCLOAK["JWKS_ENDPOINT"])

    def test_a_head_request_leaves_the_flow_open(self):
        """Django sends HEAD to ``get`` and drops the body. A HEAD request
        must not spend the state, or the grant is lost."""
        session = {}
        state = self._start(session)

        response, exchange = self._callback(state, session, method="head")

        self.assertEqual(response.status_code, 405)
        exchange.assert_not_called()
        response, _exchange = self._callback(state, session)
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(self._grant(response), response.content)

    def test_a_callback_from_another_session_or_user_is_refused(self):
        """The binding ties the flow to the session that started it. A
        refused callback sends no token request and leaves the state for
        that session."""
        cases = {
            "no binding in the session": ({}, 1),
            "a different binding": ({"step_up_binding": new_token()}, 1),
            "a different user": (None, 2),
        }
        for case, (other_session, pk) in cases.items():
            session = {}
            state = self._start(session)
            with self.subTest(case):
                callback_session = session if other_session is None else other_session
                response, exchange = self._callback(state, callback_session, pk)

                self.assertIn('"error": "state_unbound"', response.content.decode())
                exchange.assert_not_called()
                self.assertEqual(step_up_state_auth_server(state), "keycloak")

    def test_a_binding_that_is_not_text_is_refused(self):
        """constant_time_compare encodes both sides, so the binding as bytes
        would compare equal to the stored text."""
        session = {}
        state = self._start(session)
        binding = session["step_up_binding"]
        for stored in (binding.encode(), None, 1):
            with self.subTest(stored=stored):
                response, exchange = self._callback(state, {"step_up_binding": stored})

                self.assertIn('"error": "state_unbound"', response.content.decode())
                exchange.assert_not_called()
                self.assertEqual(step_up_state_auth_server(state), "keycloak")

    def test_a_failed_start_leaves_the_open_flow_able_to_complete(self):
        """A second start that cannot store its state must not replace the
        binding of the flow that is open."""
        session = {}
        state = self._start(session)
        with (
            patch("oidc.stepup.add_to_cache", side_effect=CacheWriteFailed("down")),
            self.assertRaises(CacheWriteFailed),
        ):
            self._start(session)

        response, _exchange = self._callback(state, session)

        self.assertIsNotNone(self._grant(response), response.content)

    def test_an_unusable_popup_origin_leaves_the_flow_untouched(self):
        """The page could not post the result. So the callback keeps the
        state, sends no token request and reaches no hook."""
        for origin in ("", None, "*"):
            session = {}
            state = self._start(session)
            request = RequestFactory().get(
                "/stepup/callback", {"code": "code", "state": state}
            )
            request.user = SimpleNamespace(pk=1, email="ana@example.org")
            request.session = session
            with (
                self.subTest(origin=origin),
                override_settings(STEP_UP_POPUP_ORIGIN=origin),
                patch(
                    "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
                ) as exchange,
                patch.object(StepUpCallback, "verify_step_up_context") as check,
                patch.object(StepUpCallback, "on_step_up_verified") as hook,
            ):
                response = StepUpCallback.as_view()(request)

                self.assertEqual(response.status_code, 500)
                exchange.assert_not_called()
                check.assert_not_called()
                hook.assert_not_called()
                self.assertEqual(step_up_state_auth_server(state), "keycloak")
