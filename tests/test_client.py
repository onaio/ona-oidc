"""Tests for module oidc.client"""

import base64
import hashlib
import json
import secrets
import time
import traceback
import warnings
from itertools import product
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, quote, urlencode, urlparse

from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpResponseRedirect
from django.test import TestCase
from django.test.utils import override_settings
from django.utils.functional import lazy

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from oidc.client import (
    REDIRECT_AFTER_AUTH,
    REQUEST_MODES,
    NoJSONWebKeyFound,
    NonceVerificationFailed,
    OpenIDClient,
    TokenVerificationFailed,
    UserInfoRequestFailed,
    _nonce_matches,
    state_cache_key,
)
from oidc.stepup import _step_up_state_key, build_step_up_url
from tests.error_reports import escaped_frames, reported_locals
from tests.stepup_fixtures import KEYCLOAK

#: A nonce with the shape that ``login()`` generates.
LOGIN_NONCE = "n" * 43

OPENID_CONNECT_AUTH_SERVERS = {
    "default": {
        "AUTHORIZATION_ENDPOINT": "https://example.com/oauth2/v2.0/authorize",
        "CLIENT_ID": "client",
        "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
        "SCOPE": "openid profile",
        "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
        "END_SESSION_ENDPOINT": "http://localhost:3000",
        "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
        "RESPONSE_TYPE": "code",
        "RESPONSE_MODE": "form_post",
        "USE_NONCES": True,
        "NONCE_CACHE_TIMEOUT": 600,
    },
    "pkce": {
        "AUTHORIZATION_ENDPOINT": "https://example.com/oauth2/v2.0/authorize",
        "CLIENT_ID": "client",
        "CLIENT_SECRET": "client_secret",
        "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
        "SCOPE": "openid profile",
        "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
        "END_SESSION_ENDPOINT": "http://localhost:3000",
        "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
        "RESPONSE_TYPE": "code",
        "USE_NONCES": False,
        "RESPONSE_MODE": "form_post",
        "REQUEST_MODE": "form_post",
        "USE_PKCE": True,
        "PKCE_CODE_CHALLENGE_METHOD": "S256",
        "PKCE_CODE_CHALLENGE_TIMEOUT": 600,
        "PKCE_CODE_VERIFIER_LENGTH": 128,
    },
}

LEAKY_SECRET = "s3cr3t-value"
QUERY_MODE_AUTH_SERVERS = {
    "pkce": {
        **OPENID_CONNECT_AUTH_SERVERS["pkce"],
        "CLIENT_SECRET": LEAKY_SECRET,
        "REQUEST_MODE": "query",
    }
}


class OpenIDClientTestCase(TestCase):
    """Tests for class OpenIDClient"""

    def setUp(self) -> None:
        super().setUp()

        self.maxDiff = None
        cache.clear()

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login(self, mock_token_urlsafe, mock_cache_set):
        """Returns redirect URL"""
        mock_token_urlsafe.return_value = "123"
        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            "state=123&"
            "nonce=123"
        )
        client = OpenIDClient("default")
        result = client.login()
        mock_cache_set.assert_called_once_with(
            "123",
            {"auth_server": "default", "redirect_after": None},
            600,
        )
        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(result.url, expected_url)

        # `redirect_after` arg is passed
        mock_cache_set.reset_mock()
        result = client.login("foo")
        mock_cache_set.assert_called_once_with(
            "123",
            {"auth_server": "default", "redirect_after": "foo"},
            600,
        )
        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(result.url, expected_url)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login_always_carries_state(self, mock_token_urlsafe, _mock_cache_set):
        """Every login URL carries a state value, with or without PKCE.

        The callback can only bind an authorization response to the
        browser that started the login if the IdP echoes a state value
        back, so a flow without state could never be bound.
        """
        mock_token_urlsafe.return_value = "123"
        for auth_server in ("default", "pkce"):
            with self.subTest(auth_server=auth_server):
                result_url = OpenIDClient(auth_server).login().url
                self.assertIn("state=123", result_url)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_login_redirect_is_never_cached(self):
        """The login redirect declares no-store.

        The redirect carries a per-browser state (and Set-Cookie), so a
        shared cache replaying it would hand the same login attempt to
        several browsers.
        """
        response = OpenIDClient("default").login()
        self.assertEqual(response["Cache-Control"], "no-store")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login_forwards_extra_params(self, mock_token_urlsafe, mock_cache_set):
        """The login URL carries each extra parameter before the state."""
        mock_token_urlsafe.return_value = "123"
        client = OpenIDClient("default")

        result = client.login(
            extra_params={
                "kc_idp_hint": "onadata",
                "login_hint": "alice@example.com",
                "prompt": "login",
            }
        )

        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            "kc_idp_hint=onadata&"
            "login_hint=alice%40example.com&"
            "prompt=login&"
            "state=123&"
            "nonce=123"
        )
        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(result.url, expected_url)
        mock_cache_set.assert_called_once_with(
            "123",
            {"auth_server": "default", "redirect_after": None},
            600,
        )

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(secrets, "token_urlsafe")
    def test_login_no_extra_params_keeps_url_clean(self, mock_token_urlsafe):
        """None and an empty dict add no parameter to the login URL."""
        mock_token_urlsafe.return_value = "123"
        client = OpenIDClient("default")

        unchanged_tail = "response_mode=form_post&state=123&nonce=123"

        self.assertTrue(client.login(extra_params=None).url.endswith(unchanged_tail))
        self.assertTrue(client.login(extra_params={}).url.endswith(unchanged_tail))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login_drops_reserved_authorize_params(
        self, mock_token_urlsafe, _mock_cache_set
    ):
        """An extra parameter that the client sets itself is dropped. Other
        extra parameters stay."""
        mock_token_urlsafe.return_value = "123"
        client = OpenIDClient("default")

        result_url = client.login(
            extra_params={
                "client_id": "evil",
                "redirect_uri": "https://attacker.example/cb",
                "state": "spoofed",
                "nonce": "spoofed",
                "code_challenge": "spoofed",
                "code_challenge_method": "plain",
                "request": "ey.attacker.signed.jwt",
                "request_uri": "https://attacker.example/req.jwt",
                "registration": '{"redirect_uris": ["https://attacker.example/cb"]}',
                "client_metadata": '{"redirect_uris": ["https://attacker.example/cb"]}',
                "client_metadata_uri": "https://attacker.example/metadata.json",
                "kc_idp_hint": "onadata",
            }
        ).url

        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            "kc_idp_hint=onadata&"
            "state=123&"
            "nonce=123"
        )
        self.assertEqual(result_url, expected_url)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login_extras_pkce_and_nonce_param_ordering(
        self, mock_token_urlsafe, _mock_cache_set
    ):
        """The extra parameters come before the PKCE challenge, the state and
        the nonce."""
        mock_token_urlsafe.return_value = "123"
        code_verifier_hash = hashlib.sha256("123".encode("ascii")).digest()
        code_challenge = (
            base64.urlsafe_b64encode(code_verifier_hash).rstrip(b"=").decode("ascii")
        )
        client = OpenIDClient("pkce")

        result_url = client.login(
            redirect_after="/dashboard",
            extra_params={"kc_idp_hint": "onadata"},
        ).url

        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            "kc_idp_hint=onadata&"
            f"code_challenge={code_challenge}&"
            "code_challenge_method=S256&"
            "state=123&"
            "nonce=123"
        )
        self.assertEqual(result_url, expected_url)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login_non_ascii_extra_params(
        self, mock_token_urlsafe, _mock_cache_set
    ):
        """A non-ASCII extra parameter is sent as percent-encoded UTF-8."""
        mock_token_urlsafe.return_value = "123"
        client = OpenIDClient("default")

        result_url = client.login(
            extra_params={"login_hint": "ümlaut@example.com"}
        ).url

        # UTF-8 bytes for ``ü`` percent-encoded as ``%C3%BC``
        self.assertIn("login_hint=%C3%BCmlaut%40example.com", result_url)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_logout_forwards_extra_params(self):
        """``extra_params`` are URL-encoded onto the end-session URL."""
        client = OpenIDClient("default")

        result = client.logout(
            extra_params={
                "id_token_hint": "ey.signed.jwt",
                "logout_hint": "alice@example.com",
                "ui_locales": "en-GB",
            }
        )

        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(
            result.url,
            "http://localhost:3000?"
            "id_token_hint=ey.signed.jwt&"
            "logout_hint=alice%40example.com&"
            "ui_locales=en-GB",
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                # End-session URL with `client_id` + `post_logout_redirect_uri`
                # already baked in, the way Keycloak deployments typically
                # configure it.
                "END_SESSION_ENDPOINT": (
                    "https://idp.example.com/logout?"
                    "client_id=client&post_logout_redirect_uri=https%3A%2F%2Fapp%2F"
                ),
            }
        }
    )
    def test_logout_appends_with_ampersand_when_endpoint_has_query(self):
        """When END_SESSION_ENDPOINT already carries a query string, the
        separator switches from ``?`` to ``&`` so the URL stays valid."""
        client = OpenIDClient("default")

        result_url = client.logout(
            extra_params={"id_token_hint": "ey.signed.jwt"}
        ).url

        self.assertEqual(
            result_url,
            "https://idp.example.com/logout?"
            "client_id=client&post_logout_redirect_uri=https%3A%2F%2Fapp%2F&"
            "id_token_hint=ey.signed.jwt",
        )

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_logout_no_extra_params_keeps_url_clean(self):
        """``None`` / ``{}`` / all-reserved leave the URL untouched."""
        client = OpenIDClient("default")

        self.assertEqual(client.logout().url, "http://localhost:3000")
        self.assertEqual(client.logout(extra_params=None).url, "http://localhost:3000")
        self.assertEqual(client.logout(extra_params={}).url, "http://localhost:3000")
        # All entries reserved → filtered to empty → no stray `?`.
        self.assertEqual(
            client.logout(
                extra_params={
                    "client_id": "evil",
                    "post_logout_redirect_uri": "https://attacker.example/",
                }
            ).url,
            "http://localhost:3000",
        )

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_logout_drops_reserved_end_session_params(self):
        """Caller-supplied ``client_id`` / ``post_logout_redirect_uri`` are
        filtered at the client boundary — the security guard mirrors
        ``RESERVED_AUTHORIZE_PARAMS`` on the login side."""
        client = OpenIDClient("default")

        result_url = client.logout(
            extra_params={
                "client_id": "evil",
                "post_logout_redirect_uri": "https://attacker.example/cb",
                "id_token_hint": "ey.signed.jwt",
            }
        ).url

        self.assertEqual(
            result_url,
            "http://localhost:3000?id_token_hint=ey.signed.jwt",
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "AUTHORIZATION_ENDPOINT": "https://example.com/oauth2/v2.0/authorize",
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid profile",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "END_SESSION_ENDPOINT": "http://localhost:3000",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "RESPONSE_MODE": "form_post",
                "USE_NONCES": True,
            }
        }
    )
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login_nonce_timeout_missing(self, mock_token_urlsafe, mock_cache_set):
        """Uses default nonce timeout on login if timeout not set"""
        mock_token_urlsafe.return_value = "123"
        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            "state=123&"
            "nonce=123"
        )
        client = OpenIDClient("default")
        result = client.login()
        mock_cache_set.assert_called_once_with(
            "123",
            {"auth_server": "default", "redirect_after": None},
            1800,
        )
        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(result.url, expected_url)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "AUTHORIZATION_ENDPOINT": "https://example.com/authorize?"
                "code_challenge=x&code_challenge_method=S256&p=B2C_1_signin",
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "RESPONSE_MODE": "form_post",
                "USE_PKCE": False,
            }
        }
    )
    def test_login_drops_reserved_names_that_it_does_not_send(self):
        """Without PKCE the callback sends no verifier, so a challenge in the
        endpoint query would fail the exchange."""
        result = OpenIDClient("default").login()

        query = parse_qs(urlparse(result.url).query)
        self.assertNotIn("code_challenge", query)
        self.assertNotIn("code_challenge_method", query)
        self.assertEqual(query["p"], ["B2C_1_signin"])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "AUTHORIZATION_ENDPOINT": "https://example.com/authorize?p=B2C_1_signin",
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "RESPONSE_MODE": "form_post",
            }
        }
    )
    @patch.object(secrets, "token_urlsafe")
    def test_login_keeps_the_query_of_the_authorization_endpoint(
        self, mock_token_urlsafe
    ):
        """Such as the Azure AD B2C user flow ``p``. The login parameters
        follow it, after one ``?``."""
        mock_token_urlsafe.return_value = "123"

        result = OpenIDClient("default").login()

        self.assertEqual(
            result.url,
            "https://example.com/authorize?p=B2C_1_signin&"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid&"
            "response_type=code&"
            "response_mode=form_post&"
            "state=123&"
            "nonce=123",
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "AUTHORIZATION_ENDPOINT": "https://example.com/authorize#signin",
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "RESPONSE_MODE": "form_post",
            }
        }
    )
    @patch.object(secrets, "token_urlsafe")
    def test_login_puts_its_parameters_before_a_fragment(self, mock_token_urlsafe):
        """A browser does not send the fragment. Parameters after ``#``
        would not reach the provider."""
        mock_token_urlsafe.return_value = "123"

        result = OpenIDClient("default").login()

        self.assertEqual(
            result.url,
            "https://example.com/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid&"
            "response_type=code&"
            "response_mode=form_post&"
            "state=123&"
            "nonce=123#signin",
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "AUTHORIZATION_ENDPOINT": (
                    "https://example.com/authorize?p=B2C_1+signin&bare&x=%FF&"
                    "client_id=other&client%5Fid=encoded&Client_ID=kept&"
                ),
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "RESPONSE_MODE": "form_post",
            }
        }
    )
    @patch.object(secrets, "token_urlsafe")
    def test_login_sends_each_parameter_once(self, mock_token_urlsafe):
        """OpenID Connect Core forbids a parameter more than once. A login
        parameter replaces the same name in the endpoint query, and a
        trailing ``&`` adds no empty pair. A name is compared after it is
        decoded, and in its own case. The other parameters of the endpoint
        stay as written."""
        mock_token_urlsafe.return_value = "123"

        result = OpenIDClient("default").login()

        self.assertEqual(
            result.url,
            "https://example.com/authorize?p=B2C_1+signin&bare&x=%FF&"
            "Client_ID=kept&"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid&"
            "response_type=code&"
            "response_mode=form_post&"
            "state=123&"
            "nonce=123",
        )

    def test_login_drops_an_endpoint_parameter_that_extra_params_repeats(self):
        """An extra parameter is a login parameter too, so it replaces the
        endpoint's value and is sent once."""
        server = OPENID_CONNECT_AUTH_SERVERS["default"]
        endpoint = f"{server['AUTHORIZATION_ENDPOINT']}?prompt=none&p=1"
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS={
                "default": {**server, "AUTHORIZATION_ENDPOINT": endpoint}
            }
        ):
            result = OpenIDClient("default").login(extra_params={"prompt": "login"})

        query = parse_qs(urlparse(result.url).query)
        self.assertEqual(query["prompt"], ["login"])
        self.assertEqual(query["p"], ["1"])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "RESPONSE_MODE": "form_post",
            }
        }
    )
    def test_login_without_an_authorization_endpoint_is_improperly_configured(
        self,
    ):
        """The error names the setting, rather than an AttributeError."""
        with self.assertRaisesMessage(ImproperlyConfigured, "AUTHORIZATION_ENDPOINT"):
            OpenIDClient("default").login()

    def test_login_with_a_blank_authorization_endpoint_is_improperly_configured(
        self,
    ):
        """An empty or whitespace-only endpoint gives a relative redirect,
        which does not reach the provider."""
        server = OPENID_CONNECT_AUTH_SERVERS["default"]
        for endpoint in ("", "   ", "\t\n"):
            with (
                self.subTest(endpoint=endpoint),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS={
                        "default": {**server, "AUTHORIZATION_ENDPOINT": endpoint}
                    }
                ),
                self.assertRaisesMessage(
                    ImproperlyConfigured, "AUTHORIZATION_ENDPOINT"
                ),
            ):
                OpenIDClient("default").login()

    @patch.object(cache, "set")
    def test_login_with_whitespace_around_the_authorization_endpoint_is_refused(
        self, mock_cache_set
    ):
        """A leading space gives a relative redirect, and a trailing one is
        sent to the provider as ``%20``. Nothing is cached."""
        server = OPENID_CONNECT_AUTH_SERVERS["pkce"]
        endpoint = server["AUTHORIZATION_ENDPOINT"]
        for padded in (f" {endpoint}", f"{endpoint} ", f"{endpoint}\n"):
            with (
                self.subTest(endpoint=padded),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS={
                        "pkce": {**server, "AUTHORIZATION_ENDPOINT": padded}
                    }
                ),
                self.assertRaisesMessage(
                    ImproperlyConfigured, "AUTHORIZATION_ENDPOINT"
                ),
            ):
                OpenIDClient("pkce").login(redirect_after="/next")
        mock_cache_set.assert_not_called()

    def test_login_with_a_lazy_authorization_endpoint_redirects(self):
        """A ``reverse_lazy`` endpoint is a lazy string, not a ``str``."""
        server = OPENID_CONNECT_AUTH_SERVERS["default"]
        endpoint = lazy(lambda: server["AUTHORIZATION_ENDPOINT"], str)()
        self.assertNotIsInstance(endpoint, str)
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS={
                "default": {**server, "AUTHORIZATION_ENDPOINT": endpoint}
            }
        ):
            response = OpenIDClient("default").login()

        self.assertTrue(response.url.startswith(server["AUTHORIZATION_ENDPOINT"] + "?"))

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "pkce": {
                **{
                    key: value
                    for key, value in OPENID_CONNECT_AUTH_SERVERS["pkce"].items()
                    if key != "AUTHORIZATION_ENDPOINT"
                },
                "USE_NONCES": True,
            }
        }
    )
    @patch.object(cache, "set")
    def test_login_without_an_authorization_endpoint_caches_nothing(
        self, mock_cache_set
    ):
        """The PKCE verifier and the nonce are not stored for a login that
        cannot start."""
        client = OpenIDClient("pkce")
        self.assertTrue(client.use_pkce and client.cache_nonces)

        with self.assertRaisesMessage(ImproperlyConfigured, "AUTHORIZATION_ENDPOINT"):
            client.login(redirect_after="/next")

        mock_cache_set.assert_not_called()

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login_pkce(self, mock_token_urlsafe, mock_cache_set):
        """Returns correct redirect URL for PKCE flow"""
        mock_token_urlsafe.return_value = "123"
        code_verifier_hash = hashlib.sha256(b"123").digest()
        expected_challenge = (
            base64.urlsafe_b64encode(code_verifier_hash).rstrip(b"=").decode("ascii")
        )
        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            f"code_challenge={expected_challenge}&"
            "code_challenge_method=S256&"
            "state=123"
        )
        client = OpenIDClient("pkce")
        result = client.login()
        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(result.url, expected_url)
        mock_cache_set.assert_called_once_with(state_cache_key("123"), "123", 600)
        # Two calls now: 128-byte verifier + 32-byte state.
        mock_token_urlsafe.assert_any_call(128)
        mock_token_urlsafe.assert_any_call(32)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "pkce": {
                "AUTHORIZATION_ENDPOINT": "https://example.com/oauth2/v2.0/authorize",
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid profile",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "END_SESSION_ENDPOINT": "http://localhost:3000",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "USE_NONCES": False,
                "RESPONSE_MODE": "form_post",
                "USE_PKCE": True,
                "PKCE_CODE_CHALLENGE_METHOD": "S256",
                "PKCE_CODE_CHALLENGE_TIMEOUT": 600,
            }
        }
    )
    @patch.object(secrets, "token_urlsafe")
    def test_login_pkce_default_code_verifier_length(self, mock_token_urlsafe):
        """Uses default PKCE code verifier length on login if length not set"""
        mock_token_urlsafe.return_value = "123"
        code_verifier_hash = hashlib.sha256(b"123").digest()
        expected_challenge = (
            base64.urlsafe_b64encode(code_verifier_hash).rstrip(b"=").decode("ascii")
        )
        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            f"code_challenge={expected_challenge}&"
            "code_challenge_method=S256&"
            "state=123"
        )
        client = OpenIDClient("pkce")
        result = client.login()
        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(result.url, expected_url)
        # Default code verifier length is 64; state generation requests 32.
        mock_token_urlsafe.assert_any_call(64)
        mock_token_urlsafe.assert_any_call(32)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "pkce": {
                "AUTHORIZATION_ENDPOINT": "https://example.com/oauth2/v2.0/authorize",
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid profile",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "END_SESSION_ENDPOINT": "http://localhost:3000",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "USE_NONCES": False,
                "RESPONSE_MODE": "form_post",
                "USE_PKCE": True,
                "PKCE_CODE_CHALLENGE_METHOD": "S256",
                "PKCE_CODE_VERIFIER_LENGTH": 128,
            }
        }
    )
    @patch.object(cache, "set")
    @patch.object(secrets, "token_urlsafe")
    def test_login_default_pkce_code_challenge_timeout(
        self, mock_token_urlsafe, mock_cache_set
    ):
        """Uses default PKCE code challenge timeout on login if timeout not set"""
        mock_token_urlsafe.return_value = "123"
        code_verifier_hash = hashlib.sha256(b"123").digest()
        expected_challenge = (
            base64.urlsafe_b64encode(code_verifier_hash).rstrip(b"=").decode("ascii")
        )
        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            f"code_challenge={expected_challenge}&"
            "code_challenge_method=S256&"
            "state=123"
        )
        client = OpenIDClient("pkce")
        result = client.login()
        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(result.url, expected_url)
        # Default code challenge timeout is 600
        mock_cache_set.assert_called_once_with(state_cache_key("123"), "123", 600)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "pkce": {
                "AUTHORIZATION_ENDPOINT": "https://example.com/oauth2/v2.0/authorize",
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid profile",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "END_SESSION_ENDPOINT": "http://localhost:3000",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "USE_NONCES": False,
                "RESPONSE_MODE": "form_post",
                "USE_PKCE": True,
                "PKCE_CODE_CHALLENGE_TIMEOUT": 600,
                "PKCE_CODE_VERIFIER_LENGTH": 128,
            }
        }
    )
    @patch.object(secrets, "token_urlsafe")
    def test_login_pkce_default_pkce_code_challenge_method(self, mock_token_urlsafe):
        """Uses default PKCE code challenge method on login if method not set"""
        mock_token_urlsafe.return_value = "123"
        code_verifier_hash = hashlib.sha256(b"123").digest()
        expected_challenge = (
            base64.urlsafe_b64encode(code_verifier_hash).rstrip(b"=").decode("ascii")
        )
        expected_url = (
            "https://example.com/oauth2/v2.0/authorize?"
            "client_id=client&"
            "redirect_uri=http://localhost:8000/oidc/msft/callback&"
            "scope=openid%20profile&"
            "response_type=code&"
            "response_mode=form_post&"
            f"code_challenge={expected_challenge}&"
            "code_challenge_method=S256&"  # Default code challenge method is S256
            "state=123"
        )
        client = OpenIDClient("pkce")
        result = client.login()
        self.assertIsInstance(result, HttpResponseRedirect)
        self.assertEqual(result.url, expected_url)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(requests, "post")
    def test_retrieve_tokens_using_auth_code_pkce_flow_form_post(
        self, mock_requests_post
    ):
        """Retrieves tokens using the Authorization Code + PKCE flow with form_post"""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "id_token": "id_token",
            "access_token": "access_token",
            "refresh_token": "refresh_token",
        }
        mock_requests_post.return_value = mock_response

        client = OpenIDClient("pkce")
        result = client.retrieve_tokens_using_auth_code("auth_code", "123")

        self.assertEqual(
            result,
            {
                "id_token": "id_token",
                "access_token": "access_token",
                "refresh_token": "refresh_token",
            },
        )
        # Data is sent in the request body
        mock_requests_post.assert_called_once_with(
            "https://example.com/oauth2/v2.0/token",
            data={
                "grant_type": "authorization_code",
                "code": "auth_code",
                "client_id": "client",
                "client_secret": "client_secret",
                "redirect_uri": "http://localhost:8000/oidc/msft/callback",
                "code_verifier": "123",
            },
            params=None,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=(5, 30),
            allow_redirects=False,
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "pkce": {
                **OPENID_CONNECT_AUTH_SERVERS["pkce"],
                "REQUEST_MODE": "query",
            }
        }
    )
    @patch.object(requests, "post")
    def test_retrieve_tokens_using_auth_code_pkce_flow_query(self, mock_requests_post):
        """Retrieves tokens using the Authorization Code + PKCE flow with query"""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "id_token": "id_token",
            "access_token": "access_token",
            "refresh_token": "refresh_token",
        }
        mock_requests_post.return_value = mock_response

        client = OpenIDClient("pkce")
        result = client.retrieve_tokens_using_auth_code("auth_code", "123")

        self.assertEqual(
            result,
            {
                "id_token": "id_token",
                "access_token": "access_token",
                "refresh_token": "refresh_token",
            },
        )
        # Data is sent in the query string
        mock_requests_post.assert_called_once_with(
            "https://example.com/oauth2/v2.0/token",
            data=None,
            params={
                "grant_type": "authorization_code",
                "code": "auth_code",
                "client_id": "client",
                "client_secret": "client_secret",
                "redirect_uri": "http://localhost:8000/oidc/msft/callback",
                "code_verifier": "123",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=(5, 30),
            allow_redirects=False,
        )

    def test_unknown_request_mode_is_rejected(self):
        """A REQUEST_MODE other than form_post or query fails at construction"""

        def client_with(mode):
            server = {**OPENID_CONNECT_AUTH_SERVERS["pkce"], "REQUEST_MODE": mode}
            with override_settings(OPENID_CONNECT_AUTH_SERVERS={"pkce": server}):
                return OpenIDClient("pkce")

        for mode in ("form_post", "query"):
            with self.subTest(mode):
                self.assertEqual(client_with(mode).request_mode, mode)

        for mode in ("post", "FORM_POST", " form_post"):
            with self.subTest(mode):
                with self.assertRaisesMessage(ImproperlyConfigured, repr(mode)):
                    client_with(mode)

    @patch.object(requests, "post")
    def test_an_unknown_request_mode_argument_sends_nothing(self, mock_requests_post):
        """A mode that is neither form_post nor query would send the code and
        the secret in neither the body nor the URL. The positive half is the
        form_post and query tests above."""
        client = OpenIDClient("default")
        for mode in ("post", "FORM_POST", "", 1):
            with self.subTest(mode=mode):
                with self.assertRaisesMessage(ValueError, "request_mode"):
                    client.retrieve_tokens_using_auth_code(
                        "auth_code", request_mode=mode
                    )
        mock_requests_post.assert_not_called()

    @patch.object(requests, "post")
    def test_the_request_mode_argument_overrides_the_setting(self, mock_post):
        """A ``request_mode`` argument wins over the server's mode, in both
        directions."""
        mock_post.return_value.status_code = 200
        mock_post.return_value.json.return_value = {}
        for setting, argument in (("form_post", "query"), ("query", "form_post")):
            server = {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "REQUEST_MODE": setting,
            }
            with (
                self.subTest(setting=setting),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"default": server}),
            ):
                mock_post.reset_mock()
                client = OpenIDClient("default")
                self.assertEqual(client.request_mode, setting)
                client.retrieve_tokens_using_auth_code(
                    "auth_code", request_mode=argument
                )

                sent = mock_post.call_args.kwargs
                self.assertEqual(sent["data"] is None, argument == "query")
                self.assertEqual(sent["params"] is None, argument == "form_post")

    def test_requests_timeout_setting(self):
        """``REQUESTS_TIMEOUT`` defaults to ``(5, 30)``. It takes a positive
        number or a pair of them, and anything else fails at construction."""

        def client_with(**extra):
            server = {**OPENID_CONNECT_AUTH_SERVERS["pkce"], **extra}
            with override_settings(OPENID_CONNECT_AUTH_SERVERS={"pkce": server}):
                return OpenIDClient("pkce")

        self.assertEqual(client_with().requests_timeout, (5, 30))
        for value, expected in (
            (10, 10),
            (2.5, 2.5),
            ((3, 60), (3, 60)),
            ([3, 60], (3, 60)),
        ):
            with self.subTest(value=value):
                timeout = client_with(REQUESTS_TIMEOUT=value).requests_timeout
                self.assertEqual(timeout, expected)

        for value in (None, 0, -1, True, "30", (5,), (5, 0), (5, None), (1, 2, 3)):
            with self.subTest(value=value):
                with self.assertRaisesMessage(ImproperlyConfigured, "REQUESTS_TIMEOUT"):
                    client_with(REQUESTS_TIMEOUT=value)

    def test_non_positive_nonce_cache_timeout_is_rejected(self):
        """Django's cache treats a timeout of 0 or less as already expired,
        so the username form could never be submitted."""

        def client_with(timeout):
            server = {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "NONCE_CACHE_TIMEOUT": timeout,
            }
            with override_settings(OPENID_CONNECT_AUTH_SERVERS={"default": server}):
                return OpenIDClient("default")

        self.assertEqual(client_with(1).nonce_cache_timeout, 1)
        for timeout in (0, -1, "0"):
            with self.subTest(timeout=timeout):
                with self.assertRaisesMessage(
                    ImproperlyConfigured, "NONCE_CACHE_TIMEOUT"
                ):
                    client_with(timeout)

    @patch.object(requests, "post")
    def test_retrieve_tokens_follows_no_redirect(self, mock_requests_post):
        """Requests sends the POST body again on a 307 or 308, with the code,
        the verifier and the secret. A 3xx is a failed exchange."""
        for status in (300, 301, 307, 308):
            mock_requests_post.reset_mock()
            mock_requests_post.return_value = MagicMock(
                status_code=status,
                headers={"Location": "http://evil.example/token"},
                **{"json.return_value": {"id_token": "id_token"}},
            )
            with self.subTest(status=status), self.assertLogs("oidc", "ERROR"):
                with self.assertRaises(TokenVerificationFailed):
                    OpenIDClient("default").retrieve_tokens_using_auth_code(
                        "auth_code"
                    )

                mock_requests_post.assert_called_once()
                self.assertIs(
                    mock_requests_post.call_args.kwargs["allow_redirects"], False
                )

    @patch.object(requests, "post")
    def test_retrieve_tokens_sends_the_redirect_uri_it_is_given(
        self, mock_requests_post
    ):
        """The exchange must repeat the redirect_uri of the authorize request.
        A flow with another callback passes its own."""
        mock_requests_post.return_value = MagicMock(
            status_code=200, **{"json.return_value": {"id_token": "id_token"}}
        )

        OpenIDClient("default").retrieve_tokens_using_auth_code(
            "auth_code", redirect_uri="https://app.example/other/callback"
        )

        sent = mock_requests_post.call_args.kwargs["data"]
        self.assertEqual(sent["redirect_uri"], "https://app.example/other/callback")

    @patch.object(requests, "post")
    def test_retrieve_tokens_sends_an_empty_redirect_uri_as_given(
        self, mock_requests_post
    ):
        """Only None means the configured value, as for ``request_mode``. An
        empty value is not silently swapped for the login callback."""
        mock_requests_post.return_value = MagicMock(
            status_code=200, **{"json.return_value": {"id_token": "id_token"}}
        )
        client = OpenIDClient("default")

        client.retrieve_tokens_using_auth_code("auth_code", redirect_uri=None)
        sent = mock_requests_post.call_args.kwargs["data"]
        self.assertEqual(sent["redirect_uri"], client.redirect_uri)

        client.retrieve_tokens_using_auth_code("auth_code", redirect_uri="")
        sent = mock_requests_post.call_args.kwargs["data"]
        self.assertEqual(sent["redirect_uri"], "")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "CLIENT_SECRET": "client_secret",
            }
        }
    )
    @patch.object(requests, "post")
    def test_retrieve_tokens_using_auth_code_defaults_to_form_post(
        self, mock_requests_post
    ):
        """Without REQUEST_MODE, credentials go in the request body, not the URL"""
        self.assertNotIn("REQUEST_MODE", OPENID_CONNECT_AUTH_SERVERS["default"])
        mock_requests_post.return_value = MagicMock(
            status_code=200, **{"json.return_value": {"id_token": "id_token"}}
        )

        result = OpenIDClient("default").retrieve_tokens_using_auth_code("auth_code")

        self.assertEqual(result, {"id_token": "id_token"})

        mock_requests_post.assert_called_once_with(
            "https://example.com/oauth2/v2.0/token",
            data={
                "grant_type": "authorization_code",
                "code": "auth_code",
                "client_id": "client",
                "client_secret": "client_secret",
                "redirect_uri": "http://localhost:8000/oidc/msft/callback",
            },
            params=None,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=(5, 30),
            allow_redirects=False,
        )

    def _assert_secret_not_exposed(self, mock_requests_post, logs, raised):
        # Only query mode puts the secret in the URL. Without it, the checks
        # below cannot fail.
        self.assertIn(
            LEAKY_SECRET, mock_requests_post.call_args.kwargs["params"].values()
        )
        self.assertTrue(all(record.exc_info is None for record in logs.records))
        self.assertNotIn(LEAKY_SECRET, "\n".join(logs.output))
        reported = [getattr(r, "token_response", {}) for r in logs.records]
        self.assertNotIn(LEAKY_SECRET, str(reported))
        formatted = "".join(
            traceback.format_exception(type(raised), raised, raised.__traceback__)
        )
        self.assertNotIn(LEAKY_SECRET, formatted)

    def _token_response(self, status_code, content, content_type=None):
        response = requests.Response()
        response.status_code = status_code
        if content_type:
            response.headers["Content-Type"] = content_type
        response.reason = "Error"
        response.url = (
            f"https://example.com/oauth2/v2.0/token?client_secret={LEAKY_SECRET}"
        )
        response._content = content
        return response

    def _retrieve_tokens_expecting_failure(self):
        with self.assertLogs("oidc.client", level="DEBUG") as logs:
            with self.assertRaises(TokenVerificationFailed) as raised:
                OpenIDClient("pkce").retrieve_tokens_using_auth_code("auth_code")
        return "\n".join(logs.output), logs, raised.exception

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=QUERY_MODE_AUTH_SERVERS)
    @patch.object(requests, "post")
    def test_retrieve_tokens_error_response_hides_client_secret(
        self, mock_requests_post
    ):
        """A rejected token request logs its status, never the secret"""
        cases = {
            "provider error": (
                400,
                json.dumps(
                    {
                        "error": "invalid_request",
                        "error_description": "Sensitive data in the URL.",
                    }
                ).encode(),
                "HTTP 400",
            ),
            "html error page": (502, b"<html>Bad Gateway</html>", "HTTP 502"),
        }
        for name, (status_code, body, expected_log) in cases.items():
            with self.subTest(name):
                mock_requests_post.return_value = self._token_response(
                    status_code, body
                )

                logged, logs, raised = self._retrieve_tokens_expecting_failure()

                self.assertIn(expected_log, logged)
                self.assertNotIn("HTTPError", logged)
                self._assert_secret_not_exposed(mock_requests_post, logs, raised)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=QUERY_MODE_AUTH_SERVERS)
    @patch.object(requests, "post")
    def test_retrieve_tokens_locals_hidden_from_error_reports(self, mock_requests_post):
        """An unexpected error from the exchange shows no credentials in error reports"""
        code, verifier = "c0de-value", "v3rifier-value"
        mock_requests_post.side_effect = RuntimeError("unexpected")

        frames = escaped_frames(
            lambda: OpenIDClient("pkce").retrieve_tokens_using_auth_code(
                code, verifier
            ),
            RuntimeError,
            "retrieve_tokens_using_auth_code",
        )

        self.assertIn(LEAKY_SECRET, str(frames[0].f_locals["data"]))
        self.assertIn("data", reported_locals(frames[0]))
        for frame in frames:
            for value in (LEAKY_SECRET, code, verifier):
                self.assertNotIn(value, str(reported_locals(frame)))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=QUERY_MODE_AUTH_SERVERS)
    @patch.object(requests, "post")
    def test_retrieve_tokens_connection_error_hides_client_secret(
        self, mock_requests_post
    ):
        """A token request that never gets a response does not leak the secret"""
        mock_requests_post.side_effect = requests.ConnectionError(
            "HTTPSConnectionPool(host='example.com', port=443): Max retries "
            f"exceeded with url: /oauth2/v2.0/token?client_secret={LEAKY_SECRET}"
        )

        logged, logs, raised = self._retrieve_tokens_expecting_failure()

        self.assertIn("ConnectionError", logged)
        self.assertFalse(hasattr(logs.records[0], "token_response"))
        self._assert_secret_not_exposed(mock_requests_post, logs, raised)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=QUERY_MODE_AUTH_SERVERS)
    @patch.object(requests, "post")
    def test_retrieve_tokens_unparseable_redirect_location_is_a_failure(
        self, mock_requests_post
    ):
        """Requests parses the Location of a 3xx even when it does not follow
        it. ``http://[::1/x`` raises a ValueError, not a RequestException."""
        mock_requests_post.side_effect = ValueError("Invalid IPv6 URL")

        logged, _logs, _raised = self._retrieve_tokens_expecting_failure()

        self.assertIn("ValueError", logged)

    @patch.object(requests, "post")
    def test_retrieve_tokens_failure_omits_encoded_echo(self, mock_requests_post):
        """
        A provider that echoes the secret back leaks nothing, whatever the
        encoding. The report has the response metadata, never the body.
        """
        cases = {
            "form-encoded": (
                "dummy secret",
                urlencode({"client_secret": "dummy secret"}),
                "dummy+secret",
                "application/x-www-form-urlencoded",
            ),
            "json-escaped": (
                'dummy"secret',
                json.dumps({"error_description": 'dummy"secret'}),
                'dummy\\"secret',
                "application/json",
            ),
        }
        for (name, case), mode in product(cases.items(), REQUEST_MODES):
            secret, body, echoed, content_type = case
            # The echo must dodge a plain or percent-encoded match of the secret.
            self.assertIn(echoed, body)
            self.assertNotIn(secret, body)
            self.assertNotIn(quote(secret, safe=""), body)
            server = {
                **QUERY_MODE_AUTH_SERVERS["pkce"],
                "CLIENT_SECRET": secret,
                "REQUEST_MODE": mode,
            }
            mock_requests_post.return_value = self._token_response(
                400, body.encode(), content_type
            )
            with self.subTest(name, mode=mode):
                with (
                    override_settings(OPENID_CONNECT_AUTH_SERVERS={"pkce": server}),
                    self.assertLogs("oidc.client", level="DEBUG") as logs,
                    self.assertRaises(TokenVerificationFailed),
                ):
                    OpenIDClient("pkce").retrieve_tokens_using_auth_code("auth_code")

                record = logs.records[0]
                self.assertIn("HTTP 400", record.getMessage())
                self.assertEqual(
                    record.token_response,
                    {
                        "status_code": 400,
                        "content_type": content_type,
                        "body_length": len(body),
                    },
                )

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=QUERY_MODE_AUTH_SERVERS)
    @patch.object(requests, "post")
    def test_retrieve_tokens_success_without_token_object_raises(
        self, mock_requests_post
    ):
        """A 200 whose body is not a JSON object is a handled failure"""
        cases = {
            "not json": (b"<html>Gateway login</html>", "HTTP 200 JSONDecodeError"),
            "json list": (b'["id_token"]', "HTTP 200 non-object JSON"),
        }
        for name, (body, expected_log) in cases.items():
            with self.subTest(name):
                mock_requests_post.return_value = self._token_response(200, body)

                logged, _logs, _raised = self._retrieve_tokens_expecting_failure()

                self.assertIn(expected_log, logged)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "USER_INFO_ENDPOINT": "https://example.com/oauth2/userinfo",
            }
        }
    )
    @patch.object(requests, "get")
    def test_retrieve_user_info(self, mock_requests_get):
        """Retrieves user profile claims using access token"""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "sub": "1234567890",
            "email": "user@example.com",
            "name": "John Doe",
        }
        mock_requests_get.return_value = mock_response

        client = OpenIDClient("default")
        result = client.retrieve_user_info("access_token_value")

        self.assertEqual(
            result,
            {"sub": "1234567890", "email": "user@example.com", "name": "John Doe"},
        )
        mock_requests_get.assert_called_once_with(
            "https://example.com/oauth2/userinfo",
            headers={"Authorization": "Bearer access_token_value"},
            timeout=(5, 30),
            allow_redirects=False,
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "USER_INFO_ENDPOINT": "https://example.com/oauth2/userinfo",
            }
        }
    )
    @patch.object(requests, "get")
    def test_failed_user_info_request_raises(self, mock_requests_get):
        """A userinfo request that fails, gets an error status or gets a
        body that is not JSON raises ``UserInfoRequestFailed``. The reason
        names no URL or token."""
        not_json = MagicMock(status_code=200)
        not_json.json.side_effect = ValueError("Expecting value")
        cases = {
            "Userinfo request failed: Timeout": {
                "side_effect": requests.Timeout(
                    "https://example.com/oauth2/userinfo timed out"
                )
            },
            "Userinfo request failed: status 401": {
                "return_value": MagicMock(status_code=401)
            },
            "Userinfo response is not JSON": {"return_value": not_json},
            "Userinfo request failed: status 307": {
                "return_value": MagicMock(status_code=307)
            },
            "Userinfo response is not a JSON object": {
                "return_value": MagicMock(
                    status_code=200, **{"json.return_value": ["email"]}
                )
            },
        }
        for reason, outcome in cases.items():
            with self.subTest(reason):
                mock_requests_get.configure_mock(
                    **{"side_effect": None, "return_value": None, **outcome}
                )
                with self.assertRaises(UserInfoRequestFailed) as ctx:
                    OpenIDClient("default").retrieve_user_info("access_token_value")
                self.assertEqual(str(ctx.exception), reason)
                self.assertIs(
                    mock_requests_get.call_args.kwargs["allow_redirects"], False
                )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "USER_INFO_ENDPOINT": "https://example.com/oauth2/userinfo",
            }
        }
    )
    @patch.object(requests, "get")
    def test_a_deeply_nested_user_info_body_is_a_provider_failure(
        self, mock_requests_get
    ):
        """The JSON parser raises RecursionError on a deeply nested body.
        It is a provider error, not a server error."""
        deep = MagicMock(status_code=200)
        deep.json.side_effect = RecursionError("maximum recursion depth")
        mock_requests_get.return_value = deep

        with self.assertRaises(UserInfoRequestFailed) as ctx:
            OpenIDClient("default").retrieve_user_info("access_token_value")

        self.assertEqual(str(ctx.exception), "Userinfo response is not JSON")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "USER_INFO_ENDPOINT": "https://example.com/oauth2/userinfo",
            }
        }
    )
    @patch.object(requests, "get")
    def test_a_failed_user_info_request_keeps_no_cause(self, mock_requests_get):
        """The cause can hold the Authorization header, which carries the
        access token. An error report shows the cause."""
        mock_requests_get.side_effect = requests.exceptions.InvalidHeader(
            "Invalid header value: 'Bearer access_token_value\\n'"
        )

        with self.assertRaises(UserInfoRequestFailed) as ctx:
            OpenIDClient("default").retrieve_user_info("access_token_value\n")

        self.assertEqual(str(ctx.exception), "Userinfo request failed: InvalidHeader")
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(ctx.exception.__suppress_context__)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "USER_INFO_ENDPOINT": "https://example.com/oauth2/userinfo",
            }
        }
    )
    @patch.object(requests, "get")
    def test_a_redirect_to_an_unparseable_location_is_a_provider_failure(
        self, mock_requests_get
    ):
        """Requests parses the Location of a 3xx even when it does not follow
        it. ``http://[::1/x`` raises a ValueError, not a RequestException."""
        mock_requests_get.side_effect = ValueError("Invalid IPv6 URL")
        client = OpenIDClient("default")

        with self.assertRaises(NoJSONWebKeyFound) as jwks_ctx:
            client._retrieve_jwks_related_to_kid("kid")
        with self.assertRaises(UserInfoRequestFailed) as userinfo_ctx:
            client.retrieve_user_info("access_token_value")

        self.assertEqual(str(jwks_ctx.exception), "JWKS request failed: ValueError")
        self.assertEqual(
            str(userinfo_ctx.exception), "Userinfo request failed: ValueError"
        )

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(requests, "get")
    def test_failed_jwks_request_raises_no_jwk_found(self, mock_requests_get):
        """A JWKS request that times out is a signing-key failure, which the
        callback turns into a 401. The reason names no URL."""
        mock_requests_get.side_effect = requests.Timeout(
            "https://example.com/discovery/v2.0/keys timed out"
        )

        with self.assertRaises(NoJSONWebKeyFound) as ctx:
            OpenIDClient("default")._retrieve_jwks_related_to_kid("kid")

        self.assertEqual(str(ctx.exception), "JWKS request failed: Timeout")
        mock_requests_get.assert_called_once_with(
            "https://example.com/discovery/v2.0/keys",
            timeout=(5, 30),
            allow_redirects=False,
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "USER_INFO_ENDPOINT": "https://example.com/oauth2/userinfo",
            }
        }
    )
    @patch.object(requests, "post")
    @patch.object(requests, "get")
    def test_a_location_header_that_is_not_utf8_is_a_provider_failure(
        self, mock_requests_get, mock_requests_post
    ):
        """``requests`` decodes the ``Location`` header of a redirect even
        when it does not follow it, and raises ``UnicodeDecodeError``. Each
        request gives its own provider error, not a server error."""
        mock_requests_get.side_effect = UnicodeDecodeError(
            "utf-8", b"\xff", 0, 1, "invalid start byte"
        )
        mock_requests_post.side_effect = mock_requests_get.side_effect
        client = OpenIDClient("default")
        calls = {
            "Failed to retrieve ID Token": (
                TokenVerificationFailed,
                lambda: client.retrieve_tokens_using_auth_code("auth_code"),
            ),
            "JWKS request failed: UnicodeDecodeError": (
                NoJSONWebKeyFound,
                lambda: client._retrieve_jwks_related_to_kid("kid"),
            ),
            "Userinfo request failed: UnicodeDecodeError": (
                UserInfoRequestFailed,
                lambda: client.retrieve_user_info("access_token_value"),
            ),
        }
        for reason, (error, call) in calls.items():
            with self.subTest(reason):
                with self.assertRaises(error) as ctx:
                    call()
                self.assertEqual(str(ctx.exception), reason)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(requests, "get")
    def test_a_jwks_error_status_names_the_status(self, mock_requests_get):
        """A redirect or an error status is a signing-key failure whose
        reason names the status, as the token and userinfo failures do."""
        for status in (301, 404, 500):
            mock_requests_get.return_value = MagicMock(status_code=status)
            with self.subTest(status=status):
                with self.assertRaises(NoJSONWebKeyFound) as ctx:
                    OpenIDClient("default")._retrieve_jwks_related_to_kid("kid")
                self.assertEqual(
                    str(ctx.exception), f"JWKS request failed: status {status}"
                )

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(requests, "get")
    def test_a_jwks_body_that_is_not_a_key_set_is_a_signing_key_failure(
        self, mock_requests_get
    ):
        """Not a 500 at the login callback, which catches NoJSONWebKeyFound."""
        deep = MagicMock(status_code=200)
        deep.json.side_effect = RecursionError("maximum recursion depth")
        not_json = MagicMock(status_code=200)
        not_json.json.side_effect = ValueError("Expecting value")
        for response in (
            MagicMock(status_code=200, **{"json.return_value": [1, 2]}),
            MagicMock(status_code=200, **{"json.return_value": {"keys": None}}),
            MagicMock(status_code=200, **{"json.return_value": {"keys": "x"}}),
            deep,
            not_json,
        ):
            mock_requests_get.return_value = response
            with self.subTest(response=response):
                with self.assertRaises(NoJSONWebKeyFound):
                    OpenIDClient("default")._retrieve_jwks_related_to_kid("kid")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_a_malformed_key_with_the_kid_is_a_signing_key_failure(self):
        """Not a 500 at the login callback, which catches NoJSONWebKeyFound."""
        token = jwt.encode({}, "secret", algorithm="HS256", headers={"kid": "k"})
        client = OpenIDClient("default")
        for key in (
            {"kid": "k", "kty": "RSA", "n": 5, "e": "AQAB"},
            {"kid": "k", "kty": "RSA", "n": ["a"], "e": "AQAB"},
            {"kid": "k", "kty": "RSA", "n": "!!", "e": "AQAB"},
            {"kid": "k", "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"},
        ):
            with (
                self.subTest(key=key),
                patch.object(client, "_retrieve_jwks_related_to_kid", return_value=key),
                self.assertRaises(NoJSONWebKeyFound),
            ):
                client.verify_and_decode_id_token(token)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_a_private_key_with_the_kid_is_a_signing_key_failure(self):
        """``from_jwk`` loads a JWK with private members as a private key,
        which ``jwt.decode`` cannot use. Not a 500 at the login callback."""
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token = jwt.encode({}, private_key, algorithm="RS256", headers={"kid": "k"})
        jwk = {**json.loads(RSAAlgorithm.to_jwk(private_key)), "kid": "k"}
        self.assertIn("d", jwk)
        client = OpenIDClient("default")

        with (
            patch.object(client, "_retrieve_jwks_related_to_kid", return_value=jwk),
            self.assertRaises(NoJSONWebKeyFound),
        ):
            client.verify_and_decode_id_token(token)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(requests, "get")
    def test_a_jwks_with_the_kid_still_returns_its_key(self, mock_requests_get):
        """A key without a kid, or a member that is not an object, is skipped."""
        mock_requests_get.return_value = MagicMock(
            status_code=200,
            **{"json.return_value": {"keys": ["x", {"n": 1}, {"kid": "kid"}]}},
        )

        key = OpenIDClient("default")._retrieve_jwks_related_to_kid("kid")

        self.assertEqual(key, {"kid": "kid"})

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_get_hash_algorithm(self):
        """Maps JWT algorithms to correct hash functions"""
        client = OpenIDClient("default")

        # Test RS algorithms
        self.assertEqual(client.get_hash_algorithm("RS256"), hashlib.sha256)
        self.assertEqual(client.get_hash_algorithm("RS384"), hashlib.sha384)
        self.assertEqual(client.get_hash_algorithm("RS512"), hashlib.sha512)

        # Test ES algorithms
        self.assertEqual(client.get_hash_algorithm("ES256"), hashlib.sha256)
        self.assertEqual(client.get_hash_algorithm("ES384"), hashlib.sha384)
        self.assertEqual(client.get_hash_algorithm("ES512"), hashlib.sha512)

        # Test PS algorithms
        self.assertEqual(client.get_hash_algorithm("PS256"), hashlib.sha256)
        self.assertEqual(client.get_hash_algorithm("PS384"), hashlib.sha384)
        self.assertEqual(client.get_hash_algorithm("PS512"), hashlib.sha512)

        # Test HS algorithms
        self.assertEqual(client.get_hash_algorithm("HS256"), hashlib.sha256)
        self.assertEqual(client.get_hash_algorithm("HS384"), hashlib.sha384)
        self.assertEqual(client.get_hash_algorithm("HS512"), hashlib.sha512)

        # Test unsupported algorithm
        self.assertIsNone(client.get_hash_algorithm("UNSUPPORTED"))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(jwt, "get_unverified_header")
    def test_validate_access_token_valid(self, mock_get_unverified_header):
        """Validates access token with correct at_hash"""
        client = OpenIDClient("default")

        # Create a valid at_hash for the access token
        access_token = "test_access_token"
        hash_digest = hashlib.sha256(access_token.encode("ascii")).digest()
        left_half = hash_digest[: len(hash_digest) // 2]
        expected_at_hash = (
            base64.urlsafe_b64encode(left_half).decode("ascii").rstrip("=")
        )

        verified_id_token = {"sub": "1234567890", "at_hash": expected_at_hash}
        id_token = "header.payload.signature"

        mock_get_unverified_header.return_value = {"alg": "RS256"}

        result = client.validate_access_token(verified_id_token, id_token, access_token)

        self.assertTrue(result)
        mock_get_unverified_header.assert_called_once_with(id_token)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_validate_access_token_missing_at_hash(self):
        """Returns False when at_hash is missing from ID token"""
        client = OpenIDClient("default")

        verified_id_token = {
            "sub": "1234567890"
            # No at_hash
        }
        id_token = "header.payload.signature"
        access_token = "test_access_token"

        result = client.validate_access_token(verified_id_token, id_token, access_token)

        self.assertFalse(result)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(jwt, "get_unverified_header")
    def test_validate_access_token_invalid_hash(self, mock_get_unverified_header):
        """Returns False when at_hash doesn't match access token"""
        client = OpenIDClient("default")

        verified_id_token = {"sub": "1234567890", "at_hash": "invalid_hash"}
        id_token = "header.payload.signature"
        access_token = "test_access_token"

        mock_get_unverified_header.return_value = {"alg": "RS256"}

        result = client.validate_access_token(verified_id_token, id_token, access_token)

        self.assertFalse(result)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(jwt, "get_unverified_header")
    def test_validate_access_token_unsupported_algorithm(
        self, mock_get_unverified_header
    ):
        """Raises ValueError for unsupported algorithm"""
        client = OpenIDClient("default")

        verified_id_token = {"sub": "1234567890", "at_hash": "some_hash"}
        id_token = "header.payload.signature"
        access_token = "test_access_token"

        mock_get_unverified_header.return_value = {"alg": "UNSUPPORTED"}

        with self.assertRaises(ValueError) as context:
            client.validate_access_token(verified_id_token, id_token, access_token)

        self.assertIn("Unsupported algorithm", str(context.exception))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_blank_email_claims_fetch_user_info(self):
        """User info is fetched unless the token carries a non-blank address."""
        client = OpenIDClient("default")
        for claims, expected in [
            ({"email": ""}, True),
            ({"email": "  "}, True),
            ({"email": None}, True),
            ({"emails": ["", " "]}, True),
            ({"emails": "user@example.com"}, True),
            ({"emails": ["", "user@example.com"]}, False),
            ({"email": "", "emails": ["user@example.com"]}, False),
            ({"email": "user@example.com"}, False),
        ]:
            with self.subTest(claims=claims):
                self.assertEqual(
                    client.should_retrieve_user_info({"sub": "1", **claims}), expected
                )

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_tokens_to_user_info_email_in_id_token(self):
        """Returns ID token claims when email is present"""
        client = OpenIDClient("default")

        decoded_id_token = {
            "sub": "1234567890",
            "email": "user@example.com",
            "name": "John Doe",
        }
        id_token = "header.payload.signature"
        access_token = "access_token_value"

        result = client.tokens_to_user_info(decoded_id_token, id_token, access_token)

        self.assertEqual(result, decoded_id_token)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "USER_INFO_ENDPOINT": "https://example.com/oauth2/userinfo",
            }
        }
    )
    @patch.object(OpenIDClient, "retrieve_user_info")
    @patch.object(OpenIDClient, "validate_access_token")
    def test_tokens_to_user_info_no_email_valid_access_token(
        self, mock_validate_access_token, mock_retrieve_user_info
    ):
        """Fetches user info from endpoint when email missing and access token valid"""
        client = OpenIDClient("default")

        decoded_id_token = {
            "sub": "1234567890",
            "name": "John Doe",
            # No email
        }
        id_token = "header.payload.signature"
        access_token = "access_token_value"

        mock_validate_access_token.return_value = True
        mock_retrieve_user_info.return_value = {
            "sub": "1234567890",
            "email": "user@example.com",
            "name": "John Doe",
        }

        result = client.tokens_to_user_info(decoded_id_token, id_token, access_token)

        self.assertEqual(
            result,
            {"sub": "1234567890", "email": "user@example.com", "name": "John Doe"},
        )
        mock_validate_access_token.assert_called_once_with(
            decoded_id_token, id_token, access_token
        )
        mock_retrieve_user_info.assert_called_once_with(access_token)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(OpenIDClient, "validate_access_token")
    def test_tokens_to_user_info_no_email_invalid_access_token(
        self, mock_validate_access_token
    ):
        """Raises exception when email missing and access token invalid"""
        client = OpenIDClient("default")

        decoded_id_token = {
            "sub": "1234567890",
            "name": "John Doe",
            "at_hash": "some_hash",
            # No email
        }
        id_token = "header.payload.signature"
        access_token = "access_token_value"

        mock_validate_access_token.return_value = False

        with self.assertRaises(TokenVerificationFailed) as context:
            client.tokens_to_user_info(decoded_id_token, id_token, access_token)

        self.assertIn("at_hash does not match", str(context.exception))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_tokens_to_user_info_no_email_no_access_token(self):
        """Raises exception when email missing and no access token provided"""
        client = OpenIDClient("default")

        decoded_id_token = {
            "sub": "1234567890",
            "name": "John Doe",
            # No email
        }
        id_token = "header.payload.signature"
        access_token = None

        with self.assertRaises(TokenVerificationFailed) as context:
            client.tokens_to_user_info(decoded_id_token, id_token, access_token)

        self.assertIn("no access token", str(context.exception))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_tokens_to_user_info_id_token_without_at_hash(self):
        """An ID token with no ``at_hash`` fails verification with its own reason."""
        client = OpenIDClient("default")

        with self.assertRaises(TokenVerificationFailed) as context:
            client.tokens_to_user_info(
                {"sub": "1234567890"}, "header.payload.signature", "access_token"
            )

        self.assertIn("ID token has no at_hash", str(context.exception))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    def test_tokens_to_user_info_non_string_access_token(self):
        """A non-string access token fails verification with a fixed reason."""
        client = OpenIDClient("default")

        with self.assertRaises(TokenVerificationFailed) as context:
            client.tokens_to_user_info(
                {"sub": "1234567890", "at_hash": "some_hash"},
                "header.payload.signature",
                12345,
            )

        self.assertIn("cannot compute at_hash", str(context.exception))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch.object(jwt, "get_unverified_header")
    def test_tokens_to_user_info_non_ascii_access_token(
        self, mock_get_unverified_header
    ):
        """A non-ASCII access token fails verification with a fixed reason. The
        ``UnicodeEncodeError``, which holds the token, is not chained."""
        client = OpenIDClient("default")
        decoded_id_token = {"sub": "1234567890", "at_hash": "some_hash"}
        mock_get_unverified_header.return_value = {"alg": "RS256"}

        with self.assertRaises(TokenVerificationFailed) as context:
            client.tokens_to_user_info(
                decoded_id_token, "header.payload.signature", "t\u00f6ken"
            )

        mock_get_unverified_header.assert_called_once_with("header.payload.signature")
        self.assertIn("cannot compute at_hash", str(context.exception))
        self.assertIsNone(context.exception.__context__)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **OPENID_CONNECT_AUTH_SERVERS["default"],
                "VERIFY_ACCESS_TOKEN": False,
            }
        }
    )
    @patch.object(OpenIDClient, "retrieve_user_info")
    @patch.object(OpenIDClient, "validate_access_token")
    def test_tokens_to_user_info_skips_check_when_disabled(
        self, mock_validate_access_token, mock_retrieve_user_info
    ):
        """With ``VERIFY_ACCESS_TOKEN`` off, userinfo is fetched without an ``at_hash``
        check."""
        mock_retrieve_user_info.return_value = {"email": "jdoe@example.com"}
        client = OpenIDClient("default")
        self.assertFalse(client.should_verify_access_token)

        user_info = client.tokens_to_user_info(
            {"sub": "1234567890"}, "header.payload.signature", "access_token_value"
        )

        self.assertEqual(user_info, {"email": "jdoe@example.com"})
        mock_validate_access_token.assert_not_called()
        mock_retrieve_user_info.assert_called_once_with("access_token_value")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "AUTHORIZATION_ENDPOINT": (
                    "https://example.com/oauth2/v2.0/authorize"
                ),
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid profile",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "END_SESSION_ENDPOINT": "http://localhost:3000",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "RESPONSE_MODE": "form_post",
                "USE_NONCES": False,
                "NONCE_CACHE_TIMEOUT": 600,
            }
        }
    )
    @patch("oidc.client.RSAAlgorithm.from_jwk")
    @patch("oidc.client.jwt.decode")
    @patch("oidc.client.jwt.get_unverified_header")
    @patch.object(OpenIDClient, "_retrieve_jwks_related_to_kid")
    @patch.object(secrets, "token_urlsafe")
    def test_next_round_trip_with_use_nonces_false(
        self,
        mock_token_urlsafe,
        mock_jwks,
        mock_get_header,
        mock_jwt_decode,
        _mock_from_jwk,
    ):
        """Regression test for #116: with ``USE_NONCES=False``, a
        ``next`` value passed to ``login()`` is restored on the
        callback so the post-auth redirect honors it.

        Before the fix, ``verify_and_decode_id_token`` only restored
        ``REDIRECT_AFTER_AUTH`` from cache inside the
        ``cache_nonces=True`` branch, so the value was silently
        dropped when nonces were disabled.
        """
        mock_token_urlsafe.return_value = LOGIN_NONCE
        mock_jwks.return_value = {"kty": "RSA"}
        mock_get_header.return_value = {"kid": "k1", "alg": "RS256"}
        mock_jwt_decode.return_value = {"sub": "1", "nonce": LOGIN_NONCE}

        client = OpenIDClient("default")
        client.login(redirect_after="/dashboard")

        self.assertIsNotNone(cache.get(LOGIN_NONCE))

        decoded = client.verify_and_decode_id_token("h.p.s")

        self.assertEqual(decoded[REDIRECT_AFTER_AUTH], "/dashboard")
        self.assertIsNone(cache.get(LOGIN_NONCE))

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "AUTHORIZATION_ENDPOINT": (
                    "https://example.com/oauth2/v2.0/authorize"
                ),
                "CLIENT_ID": "client",
                "JWKS_ENDPOINT": "https://example.com/discovery/v2.0/keys",
                "SCOPE": "openid profile",
                "TOKEN_ENDPOINT": "https://example.com/oauth2/v2.0/token",
                "END_SESSION_ENDPOINT": "http://localhost:3000",
                "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
                "RESPONSE_TYPE": "code",
                "RESPONSE_MODE": "form_post",
                "USE_NONCES": False,
                "NONCE_CACHE_TIMEOUT": 600,
            }
        }
    )
    @patch("oidc.client.RSAAlgorithm.from_jwk")
    @patch("oidc.client.jwt.decode")
    @patch("oidc.client.jwt.get_unverified_header")
    @patch.object(OpenIDClient, "_retrieve_jwks_related_to_kid")
    def test_no_next_with_use_nonces_false_does_not_set_redirect_after(
        self,
        mock_jwks,
        mock_get_header,
        mock_jwt_decode,
        _mock_from_jwk,
    ):
        """``USE_NONCES=False`` and no ``next``: nothing is cached,
        ``verify_and_decode_id_token`` does not invent a redirect
        target. ``REDIRECT_AFTER_AUTH`` is absent from the decoded
        token so the viewset falls back to the configured default."""
        mock_jwks.return_value = {"kty": "RSA"}
        mock_get_header.return_value = {"kid": "k1", "alg": "RS256"}
        mock_jwt_decode.return_value = {"sub": "1"}

        client = OpenIDClient("default")
        decoded = client.verify_and_decode_id_token("h.p.s")

        self.assertNotIn(REDIRECT_AFTER_AUTH, decoded)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch("oidc.client.RSAAlgorithm.from_jwk")
    @patch("oidc.client.jwt.decode")
    @patch("oidc.client.jwt.get_unverified_header")
    @patch.object(OpenIDClient, "_retrieve_jwks_related_to_kid")
    @patch.object(secrets, "token_urlsafe")
    def test_nonce_is_single_use(
        self,
        mock_token_urlsafe,
        mock_jwks,
        mock_get_header,
        mock_jwt_decode,
        _mock_from_jwk,
    ):
        """Replaying an ID token after its nonce was verified fails (#143)."""
        mock_token_urlsafe.return_value = LOGIN_NONCE
        mock_jwks.return_value = {"kty": "RSA"}
        mock_get_header.return_value = {"kid": "k1", "alg": "RS256"}
        mock_jwt_decode.return_value = {"sub": "1", "nonce": LOGIN_NONCE}

        client = OpenIDClient("default")
        self.assertTrue(client.cache_nonces)
        client.login()
        self.assertIsNotNone(cache.get(LOGIN_NONCE))

        self.assertEqual(client.verify_and_decode_id_token("h.p.s")["sub"], "1")
        self.assertIsNone(cache.get(LOGIN_NONCE))

        with self.assertRaises(NonceVerificationFailed):
            client.verify_and_decode_id_token("h.p.s")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch("oidc.client.RSAAlgorithm.from_jwk")
    @patch("oidc.client.jwt.decode")
    @patch("oidc.client.jwt.get_unverified_header")
    @patch.object(OpenIDClient, "_retrieve_jwks_related_to_kid")
    @patch.object(secrets, "token_urlsafe")
    def test_nonce_consumed_by_concurrent_request_is_refused(
        self,
        mock_token_urlsafe,
        mock_jwks,
        mock_get_header,
        mock_jwt_decode,
        _mock_from_jwk,
    ):
        """Two requests can read the nonce before either deletes it; the
        one whose delete finds nothing left must fail."""
        mock_token_urlsafe.return_value = LOGIN_NONCE
        mock_jwks.return_value = {"kty": "RSA"}
        mock_get_header.return_value = {"kid": "k1", "alg": "RS256"}
        mock_jwt_decode.return_value = {"sub": "1", "nonce": LOGIN_NONCE}

        client = OpenIDClient("default")
        client.login()
        self.assertIsNotNone(cache.get(LOGIN_NONCE))

        with patch.object(cache, "delete", return_value=False) as mock_delete:
            with self.assertRaises(NonceVerificationFailed):
                client.verify_and_decode_id_token("h.p.s")
        mock_delete.assert_called_once_with(LOGIN_NONCE)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
    @patch("oidc.client.RSAAlgorithm.from_jwk")
    @patch("oidc.client.jwt.decode")
    @patch("oidc.client.jwt.get_unverified_header")
    @patch.object(OpenIDClient, "_retrieve_jwks_related_to_kid")
    def test_nonce_naming_unrelated_cache_entry_leaves_it_alone(
        self,
        mock_jwks,
        mock_get_header,
        mock_jwt_decode,
        _mock_from_jwk,
    ):
        """The IdP echoes whatever nonce the authorize URL carried, so a
        user can make it name any cache key. Only entries ``login()`` wrote
        for this provider may be consumed."""
        mock_jwks.return_value = {"kty": "RSA"}
        mock_get_header.return_value = {"kid": "k1", "alg": "RS256"}
        unrelated = {
            "throttle_login_1.2.3.4": [1, 2, 3],
            "lockout": {"attempts": 5},
            "pkce-nonce": {"auth_server": "pkce", "redirect_after": None},
            "p" * 43: {"auth_server": "pkce", "redirect_after": None},
        }
        cache.set_many(unrelated)
        client = OpenIDClient("default")

        for key, value in unrelated.items():
            mock_jwt_decode.return_value = {"sub": "1", "nonce": key}
            with self.assertRaises(NonceVerificationFailed):
                client.verify_and_decode_id_token("h.p.s")
            self.assertEqual(cache.get(key), value)


@override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
@patch("oidc.client.RSAAlgorithm.from_jwk")
@patch("oidc.client.jwt.get_unverified_header", return_value={"kid": "k1"})
@patch.object(OpenIDClient, "_retrieve_jwks_related_to_kid", return_value={"k": 1})
class NonceLookupTestCase(TestCase):
    """Which cached nonces an ID token can spend."""

    def setUp(self):
        cache.clear()

    def decode(self, nonce, auth_server="default", **kwargs):
        """Decode a token that carries ``nonce``. ``kwargs`` go to the
        client unchanged, so a test can leave ``expected_nonce`` out."""
        claims = {"sub": "1"} if nonce is None else {"sub": "1", "nonce": nonce}
        with patch("oidc.client.jwt.decode", return_value=claims):
            return OpenIDClient(auth_server).verify_and_decode_id_token(
                "h.p.s", **kwargs
            )

    def test_an_explicit_none_expected_nonce_is_a_mismatch(self, *_mocks):
        """A caller that lost its stored nonce must not fall back to the
        login check, which accepts a token with no nonce when
        ``USE_NONCES`` is False."""
        self.assertFalse(OpenIDClient("pkce").cache_nonces)
        self.assertEqual(self.decode(None, "pkce")["sub"], "1")
        for nonce in (None, LOGIN_NONCE):
            with (
                self.subTest(nonce=nonce),
                self.assertRaises(NonceVerificationFailed),
            ):
                self.decode(nonce, "pkce", expected_nonce=None)

    def test_an_empty_expected_nonce_matches_nothing(self, *_mocks):
        """A missing stored nonce must not match an empty token nonce."""
        self.assertTrue(_nonce_matches(LOGIN_NONCE, LOGIN_NONCE))
        self.assertFalse(_nonce_matches("", ""))

    def test_an_expected_nonce_that_is_not_ascii_text_matches_nothing(self, *_mocks):
        """``compare_digest`` raises on bytes or non-ASCII text, which would
        be a server error, not a refusal."""
        self.assertTrue(_nonce_matches(LOGIN_NONCE, LOGIN_NONCE))
        for expected in (5, b"x", LOGIN_NONCE.encode(), "\u00e9" * 43):
            with self.subTest(expected=expected):
                self.assertFalse(_nonce_matches(LOGIN_NONCE, expected))

    def test_a_nonce_of_another_shape_is_not_looked_up(self, *_mocks):
        """The entry is this server's, so only the shape check refuses it."""
        entry = {"auth_server": "default", "redirect_after": "/x"}
        cache.set("123", entry)

        with self.assertRaises(NonceVerificationFailed):
            self.decode("123")

        self.assertEqual(cache.get("123"), entry)

    def test_a_login_nonce_of_the_right_shape_is_spent(self, *_mocks):
        """The positive half of the shape check."""
        cache.set(LOGIN_NONCE, {"auth_server": "default", "redirect_after": "/x"})

        self.assertEqual(self.decode(LOGIN_NONCE)["sub"], "1")
        self.assertIsNone(cache.get(LOGIN_NONCE))

    def test_the_nonce_login_sends_is_spent_once(self, *_mocks):
        """The other tests mock ``secrets.token_urlsafe``. Here login makes
        its own nonce, so the shape check must accept what login sends."""
        url = OpenIDClient("default").login().url
        nonce = parse_qs(urlparse(url).query)["nonce"][0]
        self.assertEqual(cache.get(nonce)["auth_server"], "default")

        self.assertEqual(self.decode(nonce)["sub"], "1")
        self.assertIsNone(cache.get(nonce))
        with self.assertRaises(NonceVerificationFailed):
            self.decode(nonce)

    def test_an_expected_nonce_skips_the_login_cache(self, *_mocks):
        """A match passes, a mismatch or a missing nonce fails, and the
        login entry stays in each case."""
        entry = {"auth_server": "default", "redirect_after": "/x"}
        cache.set(LOGIN_NONCE, entry)

        self.assertEqual(
            self.decode(LOGIN_NONCE, expected_nonce=LOGIN_NONCE)["sub"], "1"
        )
        for nonce in ("m" * 43, None):
            with (
                self.subTest(nonce=nonce),
                self.assertRaises(NonceVerificationFailed),
            ):
                self.decode(nonce, expected_nonce=LOGIN_NONCE)
        self.assertEqual(cache.get(LOGIN_NONCE), entry)

    def test_a_nonce_that_is_not_ascii_is_a_mismatch(self, *_mocks):
        """A lone surrogate cannot be encoded. It must fail as a nonce
        mismatch, not raise ``UnicodeEncodeError``."""
        self.assertEqual(
            self.decode(LOGIN_NONCE, expected_nonce=LOGIN_NONCE)["sub"], "1"
        )
        for nonce in ("\ud800" * 43, "\u00e9" * 43, "n" * 42 + "\u212a"):
            with (
                self.subTest(nonce=ascii(nonce[-1])),
                self.assertRaises(NonceVerificationFailed),
            ):
                self.decode(nonce, expected_nonce=LOGIN_NONCE)

    def test_the_expected_nonce_is_hidden_in_error_reports(self, *_mocks):
        """A caller can pass the nonce of its flow. A bare decorator hides
        each local, as the decorators of the callers do."""
        error = jwt.InvalidTokenError("the token is not valid")
        with patch("oidc.client.jwt.decode", side_effect=error):
            frames = escaped_frames(
                lambda: OpenIDClient("default").verify_and_decode_id_token(
                    "h.p.s", expected_nonce=LOGIN_NONCE
                ),
                jwt.InvalidTokenError,
                "verify_and_decode_id_token",
            )
        self.assertEqual(frames[0].f_locals["expected_nonce"], LOGIN_NONCE)

        shown = reported_locals(frames[0])

        self.assertNotIn(LOGIN_NONCE, repr(shown))
        self.assertNotIn("h.p.s", repr(shown))


ID_TOKEN_VALIDATION_AUTH_SERVERS = {
    "default": {
        **OPENID_CONNECT_AUTH_SERVERS["default"],
        "USE_NONCES": False,
    }
}


@override_settings(OPENID_CONNECT_AUTH_SERVERS=ID_TOKEN_VALIDATION_AUTH_SERVERS)
class IDTokenValidationTestCase(TestCase):
    """Signature-level tests for ID token verification.

    These sign real tokens with a real RSA keypair and run real
    verification; only the JWKS network fetch is mocked.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        jwk = json.loads(RSAAlgorithm.to_jwk(cls.private_key.public_key()))
        jwk["kid"] = "test-kid"
        cls.jwks = {"keys": [jwk]}

    def _claims(self, **overrides):
        now = int(time.time())
        claims = {"aud": "client", "iat": now, "exp": now + 300, "sub": "user-1"}
        claims.update(overrides)
        return {k: v for k, v in claims.items() if v is not None}

    def _sign(self, claims):
        return jwt.encode(
            claims, self.private_key, algorithm="RS256", headers={"kid": "test-kid"}
        )

    def _verify(self, token):
        jwks_response = MagicMock(
            status_code=200, **{"json.return_value": self.jwks}
        )
        with patch.object(requests, "get", return_value=jwks_response):
            return OpenIDClient("default").verify_and_decode_id_token(token)

    def test_valid_rs256_token_decodes(self):
        """A properly signed RS256 token with the expected audience decodes."""
        decoded = self._verify(self._sign(self._claims()))
        self.assertEqual(decoded["sub"], "user-1")

    def test_header_chosen_algorithm_outside_allowlist_is_rejected(self):
        """The token's own alg header cannot select the verification algorithm."""
        cases = {
            "HS256 with a guessed shared secret": jwt.encode(
                self._claims(), "guess", algorithm="HS256", headers={"kid": "test-kid"}
            ),
            "unsigned alg=none": jwt.encode(
                self._claims(), None, algorithm="none", headers={"kid": "test-kid"}
            ),
        }
        for name, token in cases.items():
            with self.subTest(name):
                with self.assertRaises(jwt.InvalidTokenError):
                    self._verify(token)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **ID_TOKEN_VALIDATION_AUTH_SERVERS["default"],
                "ID_TOKEN_ALLOWED_ALGORITHMS": ["RS256"],
            }
        }
    )
    def test_configured_algorithm_allowlist_narrows_the_default(self):
        """A configured allowlist rejects an RSA-family algorithm it omits."""
        rs384_token = jwt.encode(
            self._claims(),
            self.private_key,
            algorithm="RS384",
            headers={"kid": "test-kid"},
        )
        with self.assertRaises(jwt.InvalidTokenError):
            self._verify(rs384_token)
        decoded = self._verify(self._sign(self._claims()))
        self.assertEqual(decoded["sub"], "user-1")

    def test_default_allowlist_covers_the_rsa_family(self):
        """With no allowlist configured, other RSA-family algorithms verify."""
        rs384_token = jwt.encode(
            self._claims(),
            self.private_key,
            algorithm="RS384",
            headers={"kid": "test-kid"},
        )
        decoded = self._verify(rs384_token)
        self.assertEqual(decoded["sub"], "user-1")

    def test_invalid_algorithm_allowlist_config_is_rejected(self):
        """An allowlist outside the RSA family fails at client construction."""
        for name, value in {
            "symmetric algorithm": ["RS256", "HS256"],
            "non-RSA asymmetric algorithm": ["ES256"],
            "empty list": [],
            "bare string instead of a list": "RS256",
        }.items():
            with self.subTest(name):
                with override_settings(
                    OPENID_CONNECT_AUTH_SERVERS={
                        "default": {
                            **ID_TOKEN_VALIDATION_AUTH_SERVERS["default"],
                            "ID_TOKEN_ALLOWED_ALGORITHMS": value,
                        }
                    }
                ):
                    with self.assertRaises(ImproperlyConfigured):
                        OpenIDClient("default")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **ID_TOKEN_VALIDATION_AUTH_SERVERS["default"],
                "ISSUER": "https://idp.example.com",
            }
        }
    )
    def test_configured_issuer_is_enforced(self):
        """With ISSUER set, a token with the wrong or no iss is rejected."""
        for name, iss in {
            "wrong issuer": "https://evil.example.com",
            "missing issuer": None,
        }.items():
            with self.subTest(name):
                with self.assertRaises(jwt.InvalidTokenError):
                    self._verify(self._sign(self._claims(iss=iss)))
        decoded = self._verify(
            self._sign(self._claims(iss="https://idp.example.com"))
        )
        self.assertEqual(decoded["sub"], "user-1")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                **ID_TOKEN_VALIDATION_AUTH_SERVERS["default"],
                "ISSUER": "https://idp.example.com/tenant",
            }
        }
    )
    def test_issuer_substring_match_is_rejected(self):
        """A token iss that is only a substring of ISSUER is rejected.

        PyJWT 2.10.0 matched issuers by substring containment
        (GHSA-75c5-xw7c-p5pm) and accepted both of these tokens;
        setup.cfg requires >=2.10.1 so the match stays exact.
        """
        for name, iss in {
            "prefix of the configured issuer": "https://idp.example.com/",
            "empty issuer": "",
        }.items():
            with self.subTest(name):
                with self.assertRaises(jwt.InvalidTokenError):
                    self._verify(self._sign(self._claims(iss=iss)))

    def test_missing_issuer_config_logs_warning(self):
        """Verification without a configured ISSUER warns that iss is unchecked."""
        with self.assertLogs("oidc.client", level="WARNING") as logs:
            self._verify(self._sign(self._claims()))
        self.assertIn("ISSUER", "\n".join(logs.output))

    def test_token_missing_required_claims_is_rejected(self):
        """A token lacking exp, iat or sub is rejected despite a valid signature."""
        for missing in ("exp", "iat", "sub"):
            with self.subTest(missing=missing):
                with self.assertRaises(jwt.InvalidTokenError):
                    self._verify(self._sign(self._claims(**{missing: None})))

    def test_kid_resolving_to_non_rsa_key_is_a_handled_rejection(self):
        """A kid that resolves to a non-RSA JWKS key rejects, not crashes."""
        ec_key = ec.generate_private_key(ec.SECP256R1())
        jwk = json.loads(ECAlgorithm.to_jwk(ec_key.public_key()))
        jwk["kid"] = "ec-kid"
        token = jwt.encode(
            self._claims(), ec_key, algorithm="ES256", headers={"kid": "ec-kid"}
        )
        jwks_response = MagicMock(
            status_code=200, **{"json.return_value": {"keys": [jwk]}}
        )
        with patch.object(requests, "get", return_value=jwks_response):
            with self.assertRaises(NoJSONWebKeyFound):
                OpenIDClient("default").verify_and_decode_id_token(token)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {**ID_TOKEN_VALIDATION_AUTH_SERVERS["default"], "ISSUER": ""}
        }
    )
    def test_empty_issuer_behaves_like_unset(self):
        """ISSUER='' skips the iss check with the warning, same as unset."""
        with self.assertLogs("oidc.client", level="WARNING"):
            decoded = self._verify(self._sign(self._claims()))
        self.assertEqual(decoded["sub"], "user-1")

    def test_small_clock_skew_is_tolerated(self):
        """A token whose iat is seconds ahead (IdP clock skew) verifies."""
        decoded = self._verify(self._sign(self._claims(iat=int(time.time()) + 10)))
        self.assertEqual(decoded["sub"], "user-1")

    def test_expired_token_is_rejected(self):
        """A token past its exp, beyond any leeway, is rejected."""
        past = int(time.time()) - 3600
        with self.assertRaises(jwt.InvalidTokenError):
            self._verify(self._sign(self._claims(iat=past, exp=past + 300)))

    def test_token_signed_with_a_different_key_is_rejected(self):
        """A signature from any key other than the JWKS key fails."""
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token = jwt.encode(
            self._claims(), other, algorithm="RS256", headers={"kid": "test-kid"}
        )
        with self.assertRaises(jwt.InvalidTokenError):
            self._verify(token)

    def test_wrong_audience_is_rejected(self):
        """A token minted for a different client id is rejected."""
        with self.assertRaises(jwt.InvalidTokenError):
            self._verify(self._sign(self._claims(aud="other-client")))

    def test_multi_audience_token_needs_azp_naming_this_client(self):
        """A token with several audiences needs ``azp`` equal to the client id."""
        for name, azp, error in [
            ("missing azp", None, jwt.MissingRequiredClaimError),
            ("azp naming another client", "other-client", jwt.InvalidAudienceError),
        ]:
            with self.subTest(name):
                with self.assertRaises(error):
                    self._verify(
                        self._sign(self._claims(aud=["client", "other"], azp=azp))
                    )
        decoded = self._verify(
            self._sign(self._claims(aud=["client", "other"], azp="client"))
        )
        self.assertEqual(decoded["sub"], "user-1")

    def test_single_audience_token_does_not_need_azp(self):
        """A token for this client alone verifies with or without ``azp``.

        This test passes without the ``azp`` check too. It fails if the
        check reaches these tokens.
        """
        for name, claims in {
            "audience list of one, no azp": {"aud": ["client"]},
            "this client listed twice, no azp": {"aud": ["client", "client"]},
            "audience string, azp of another client": {
                "aud": "client",
                "azp": "mobile-client",
            },
        }.items():
            with self.subTest(name):
                decoded = self._verify(self._sign(self._claims(**claims)))
                self.assertEqual(decoded["sub"], "user-1")

    def _verify_with_settings(self, token, **overrides):
        servers = {
            "default": {**ID_TOKEN_VALIDATION_AUTH_SERVERS["default"], **overrides}
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            return self._verify(token)

    def test_azp_check_can_be_turned_off(self):
        """With ``ID_TOKEN_VERIFY_AZP`` off, a multi-audience token needs no ``azp``."""
        tokens = {
            "missing azp": self._sign(self._claims(aud=["client", "other"])),
            "azp naming another client": self._sign(
                self._claims(aud=["client", "other"], azp="other-client")
            ),
        }
        for name, token in tokens.items():
            with self.subTest(name):
                with self.assertRaises(jwt.InvalidTokenError):
                    self._verify(token)
                for value in (False, "False"):
                    decoded = self._verify_with_settings(
                        token, ID_TOKEN_VERIFY_AZP=value
                    )
                    self.assertEqual(decoded["sub"], "user-1")

    def test_sub_requirement_can_be_turned_off(self):
        """With ``ID_TOKEN_REQUIRE_SUB`` off, a token without ``sub`` decodes."""
        token = self._sign(self._claims(sub=None))
        with self.assertRaises(jwt.MissingRequiredClaimError):
            self._verify(token)
        for value in (False, "False"):
            with self.subTest(value=value):
                decoded = self._verify_with_settings(token, ID_TOKEN_REQUIRE_SUB=value)
                self.assertNotIn("sub", decoded)
                self.assertEqual(decoded["aud"], "client")


@override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
class GeneratePkceCodeChallengeTestCase(TestCase):
    """Tests for method OpenIDClient.generate_pkce_code_challenge"""

    def test_the_challenge_is_the_rfc_7636_example(self):
        """RFC 7636 Appendix B gives this verifier and its S256 challenge."""
        challenge = OpenIDClient("pkce").generate_pkce_code_challenge(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        )

        self.assertEqual(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")


class FixedPkceClient(OpenIDClient):
    """A client that makes its PKCE values under the public names."""

    def generate_pkce_code_verifier(self):
        return "v" * 43

    def generate_pkce_code_challenge(self, code_verifier):
        return f"challenge-of-{code_verifier}"


@override_settings(OPENID_CONNECT_AUTH_SERVERS=OPENID_CONNECT_AUTH_SERVERS)
class DeprecatedPkceNamesTestCase(TestCase):
    """The PKCE helpers were renamed. The old names stay for one release."""

    def setUp(self):
        cache.clear()

    def test_the_old_names_warn_and_give_the_new_results(self):
        """A caller of the old names keeps working and is told to move."""
        client = OpenIDClient("pkce")

        with self.assertWarns(DeprecationWarning):
            verifier = client._generate_pkce_code_verifier()
        with self.assertWarns(DeprecationWarning):
            challenge = client._generate_pkce_code_challenge(verifier)

        self.assertEqual(len(verifier), client.pkce_code_verifier_length)
        self.assertEqual(challenge, client.generate_pkce_code_challenge(verifier))

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={**OPENID_CONNECT_AUTH_SERVERS, "kc": KEYCLOAK}
    )
    def test_login_and_step_up_call_the_public_names(self):
        """An override of a public name sets the challenge in both URLs and
        the verifier in both cache entries. A call to an old name raises
        here, because its warning is an error."""
        verifier = "v" * 43
        challenge = f"challenge-of-{verifier}"

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            login_url = FixedPkceClient("pkce").login().url
            with patch("oidc.stepup.OpenIDClient", FixedPkceClient):
                step_up_url, state = build_step_up_url("kc")

        login_query = parse_qs(urlparse(login_url).query)
        self.assertEqual(login_query["code_challenge"], [challenge])
        self.assertEqual(cache.get(state_cache_key(login_query["state"][0])), verifier)
        step_up_query = parse_qs(urlparse(step_up_url).query)
        self.assertEqual(step_up_query["code_challenge"], [challenge])
        self.assertEqual(
            cache.get(_step_up_state_key(state))["code_verifier"], verifier
        )
