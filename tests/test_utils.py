"""Tests for module oidc.utils"""

import time

from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.test import TestCase
from django.test.utils import override_settings

import jwt
from rest_framework.test import APIRequestFactory

from oidc.utils import (
    add_query,
    authenticate_sso,
    email_claim_is_unverified,
    get_login_query_param_allowlist,
    is_safe_login_redirect,
    is_token,
    new_token,
    str_to_bool,
)
from tests.error_reports import escaped_frames, reported_locals


class TestAuthenticateSSO(TestCase):
    """Tests for the public SSO verification entry point."""

    def setUp(self):
        self.factory = APIRequestFactory()
        self.user = get_user_model().objects.create(
            username="jdoe", email="jdoe@example.com", is_active=True
        )

    def _request(self, sso=None):
        request = self.factory.get("/")
        if sso is not None:
            request.COOKIES["SSO"] = sso
        return request

    @override_settings(OPENID_CONNECT_VIEWSET_CONFIG={"JWT_SECRET_KEY": "abc"})
    def test_invalid_tokens_return_none_instead_of_raising(self):
        """Malformed or expired tokens are an authentication miss, not a 500."""
        tokens = {
            "malformed": "not-a-jwt",
            "expired": jwt.encode(
                {"email": "jdoe@example.com", "exp": 0}, "abc", algorithm="HS256"
            ),
        }
        for name, token in tokens.items():
            with self.subTest(name):
                self.assertIsNone(authenticate_sso(self._request(token)))

    @override_settings(OPENID_CONNECT_VIEWSET_CONFIG={"JWT_SECRET_KEY": "abc"})
    def test_token_without_exp_is_rejected(self):
        """A token with no expiry is a forever-credential; refuse it."""
        token = jwt.encode({"email": "jdoe@example.com"}, "abc", algorithm="HS256")
        self.assertIsNone(authenticate_sso(self._request(token)))

    @override_settings(OPENID_CONNECT_VIEWSET_CONFIG={"JWT_SECRET_KEY": "abc"})
    def test_blank_cookie_value_matches_no_account(self):
        """A blank value matches no account, not even one stored without it."""
        for username, email in [("blank", ""), ("spaces", "  ")]:
            get_user_model().objects.create(
                username=username, email=email, is_active=True
            )
        exp = int(time.time()) + 60
        for value in ["", "  "]:
            with self.subTest(value=value):
                token = jwt.encode(
                    {"email": value, "exp": exp}, "abc", algorithm="HS256"
                )
                self.assertIsNone(authenticate_sso(self._request(token)))
        token = jwt.encode(
            {"email": "jdoe@example.com", "exp": exp}, "abc", algorithm="HS256"
        )
        self.assertEqual(authenticate_sso(self._request(token)), (self.user, True))

    def test_missing_or_empty_secret_raises_improperly_configured(self):
        """A token can never be verified against a missing/empty secret."""
        token = jwt.encode({"email": "jdoe@example.com"}, "abc", algorithm="HS256")
        for config in ({}, {"JWT_SECRET_KEY": ""}):
            with self.subTest(config=config):
                with override_settings(OPENID_CONNECT_VIEWSET_CONFIG=config):
                    with self.assertRaises(ImproperlyConfigured):
                        authenticate_sso(self._request(token))

    def test_locals_hidden_from_error_reports(self):
        """
        An error from inside jwt.decode shows no signing key or cookie in error
        reports, in authenticate_sso's frame or in PyJWT's
        """
        # PyJWT refuses an SSH-key-shaped HMAC secret with InvalidKeyError,
        # which authenticate_sso lets escape.
        secret = "ssh-rsa s3cr3t-jwt-value"
        cookie = jwt.encode({"email": "jdoe@example.com"}, "abc", algorithm="HS256")
        request = self.factory.get("/", HTTP_SSO=cookie)

        with override_settings(
            OPENID_CONNECT_VIEWSET_CONFIG={"JWT_SECRET_KEY": secret}
        ):
            frames = escaped_frames(
                lambda: authenticate_sso(request),
                jwt.InvalidKeyError,
                "authenticate_sso",
            )

        self.assertTrue(any(f.f_locals.get("key") == secret for f in frames[1:]))
        self.assertIn("secret_key", reported_locals(frames[0]))
        for frame in frames:
            for value in (secret, cookie):
                self.assertNotIn(value, str(reported_locals(frame)))


class TestGetLoginQueryParamAllowlist(TestCase):
    """Tests for function get_login_query_param_allowlist"""

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {
                "LOGIN_QUERY_PARAM_ALLOWLIST": ["prompt", "ui_locales"],
            },
        }
    )
    def test_returns_configured_allowlist(self):
        """The configured names come back as a frozenset."""
        self.assertEqual(
            get_login_query_param_allowlist("default"),
            frozenset({"prompt", "ui_locales"}),
        )

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"default": {"CLIENT_ID": "client"}})
    def test_returns_empty_when_key_missing(self):
        """A server with no allowlist forwards no parameter."""
        self.assertEqual(get_login_query_param_allowlist("default"), frozenset())

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={})
    def test_returns_empty_for_unknown_auth_server(self):
        """A server that is not configured forwards no parameter."""
        self.assertEqual(get_login_query_param_allowlist("default"), frozenset())

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {"LOGIN_QUERY_PARAM_ALLOWLIST": "prompt"},
        }
    )
    def test_string_misconfig_raises_improperly_configured(self):
        """A string allowlist would be read letter by letter, so it raises."""
        with self.assertRaises(ImproperlyConfigured):
            get_login_query_param_allowlist("default")


class TestIsSafeLoginRedirect(TestCase):
    """Tests for function is_safe_login_redirect"""

    def setUp(self):
        self.factory = APIRequestFactory()

    def _request(self):
        return self.factory.get("/")

    def test_path_only_is_safe(self):
        """A path on this host is safe."""
        self.assertTrue(
            is_safe_login_redirect("/dashboard", "default", self._request())
        )

    def test_empty_url_is_unsafe(self):
        """An empty URL and None are not safe."""
        self.assertFalse(is_safe_login_redirect("", "default", self._request()))
        self.assertFalse(is_safe_login_redirect(None, "default", self._request()))

    def test_same_host_absolute_url_is_safe(self):
        """An absolute URL on the host of the request is safe."""
        request = self._request()
        same_host_url = f"http://{request.get_host()}/dashboard"
        self.assertTrue(is_safe_login_redirect(same_host_url, "default", request))

    def test_other_host_without_allowlist_is_unsafe(self):
        """Another host is not safe when no host is allowed."""
        self.assertFalse(
            is_safe_login_redirect(
                "https://attacker.example/phish", "default", self._request()
            )
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {"LOGIN_REDIRECT_ALLOWED_HOSTS": ["spa.example.com"]},
        }
    )
    def test_other_host_with_allowlist_is_safe(self):
        """A host in LOGIN_REDIRECT_ALLOWED_HOSTS is safe."""
        self.assertTrue(
            is_safe_login_redirect(
                "https://spa.example.com/dashboard", "default", self._request()
            )
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {"LOGIN_REDIRECT_ALLOWED_HOSTS": ["spa.example.com"]},
        }
    )
    def test_other_host_outside_allowlist_is_unsafe(self):
        """A host that is not in the allowlist is not safe."""
        self.assertFalse(
            is_safe_login_redirect(
                "https://attacker.example/phish", "default", self._request()
            )
        )

    def test_javascript_scheme_is_unsafe(self):
        """A javascript URL is not safe."""
        self.assertFalse(
            is_safe_login_redirect("javascript:alert(1)", "default", self._request())
        )

    def test_protocol_relative_url_is_unsafe(self):
        """A URL that starts with // goes to another host, so it is not safe."""
        self.assertFalse(
            is_safe_login_redirect(
                "//attacker.example/phish", "default", self._request()
            )
        )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "default": {"LOGIN_REDIRECT_ALLOWED_HOSTS": "spa.example.com"},
        }
    )
    def test_string_misconfig_raises_improperly_configured(self):
        """A string host list would be read letter by letter, so it raises."""
        with self.assertRaises(ImproperlyConfigured):
            is_safe_login_redirect(
                "https://spa.example.com/x", "default", self._request()
            )


class TestStrToBool(TestCase):
    """Tests for function str_to_bool"""

    def test_false_spellings_are_false(self):
        """Each false spelling, in any case and with padding, gives False."""
        for val in ["False", "false", "FALSE", "0", "no", "off", " false "]:
            with self.subTest(val=val):
                self.assertIs(str_to_bool(val), False)

    def test_true_spellings_are_true(self):
        """Each true spelling, in any case and with padding, gives True."""
        for val in ["True", "true", "TRUE", "1", "yes", "on", " true "]:
            with self.subTest(val=val):
                self.assertIs(str_to_bool(val), True)

    def test_non_strings_pass_through(self):
        """A value that is not text is returned as it is."""
        for val in [True, False, None, 0, 1]:
            with self.subTest(val=val):
                self.assertIs(str_to_bool(val), val)

    def test_unrecognized_string_raises_improperly_configured(self):
        """A misspelled value raises, so that it cannot act as True."""
        with self.assertRaises(ImproperlyConfigured):
            str_to_bool("flase")

    def test_blank_string_raises_improperly_configured(self):
        """Blank text is not a bool, so it raises."""
        for val in ["", "   "]:
            with self.subTest(val=val):
                with self.assertRaises(ImproperlyConfigured):
                    str_to_bool(val)


class TestEmailClaimIsUnverified(TestCase):
    """Tests for function email_claim_is_unverified"""

    def test_each_shape_of_email_verified(self):
        """Text and bool values, with and without the require setting."""
        cases = [
            ({"email_verified": True}, False, False),
            ({"email_verified": "true"}, False, False),
            ({"email_verified": " TRUE "}, False, False),
            ({"email_verified": False}, False, True),
            ({"email_verified": "false"}, False, True),
            ({}, False, False),
            ({"email_verified": True}, True, False),
            ({"email_verified": False}, True, True),
            ({}, True, True),
        ]
        for claims, require_claim, unverified in cases:
            with self.subTest(claims=claims, require_claim=require_claim):
                self.assertIs(
                    email_claim_is_unverified(claims, require_claim), unverified
                )

    def test_an_unset_require_setting_is_returned_as_a_bool(self):
        """The caller can pass None or an int. The result is still a bool."""
        self.assertIs(email_claim_is_unverified({}, None), False)
        self.assertIs(email_claim_is_unverified({}, 1), True)

    def test_a_text_false_counts_as_unset_or_unverified(self):
        """A setting or a claim given as the text "False" is not true."""
        for text in ("False", "false"):
            with self.subTest(text=text):
                self.assertIs(email_claim_is_unverified({}, text), False)
                self.assertIs(
                    email_claim_is_unverified({"email_verified": text}, False), True
                )
        self.assertIs(email_claim_is_unverified({}, "True"), True)


class TestTokens(TestCase):
    """``is_token`` decides whether a value from a request reaches a cache key."""

    def test_each_new_token_is_accepted_and_unique(self):
        """A collision would let one flow read another's state."""
        tokens = {new_token() for _ in range(20)}

        self.assertEqual(len(tokens), 20)
        self.assertTrue(all(is_token(token) for token in tokens))

    def test_values_of_another_shape_are_refused(self):
        """Memcached refuses long keys, spaces and control characters."""
        token = new_token()
        self.assertTrue(is_token(token))
        refused = {
            "too long": token + "a",
            "too short": token[:-1],
            "another alphabet": "+" * len(token),
            "a space": token[:-1] + " ",
            "a newline": token[:-1] + "\n",
            "empty": "",
            "None": None,
            "an int": 123,
            "bytes": token.encode(),
        }
        for case, value in refused.items():
            with self.subTest(case):
                self.assertFalse(is_token(value))


class AddQueryTestCase(TestCase):
    """Tests for function add_query"""

    def test_the_query_is_added_after_the_query_of_the_endpoint(self):
        """The parameters of the endpoint stay as written, with no empty pair
        for a trailing ``&``. A fragment stays at the end."""
        cases = (
            ("https://idp/auth", "https://idp/auth?a=1"),
            ("https://idp/auth?", "https://idp/auth?a=1"),
            (
                "https://idp/auth?p=B+1&bare&x=%FF&",
                "https://idp/auth?p=B+1&bare&x=%FF&a=1",
            ),
            ("https://idp/auth#f", "https://idp/auth?a=1#f"),
            ("https://idp/auth?p=1#f", "https://idp/auth?p=1&a=1#f"),
        )
        for endpoint, expected in cases:
            with self.subTest(endpoint=endpoint):
                self.assertEqual(add_query(endpoint, ["a"], "a=1"), expected)

    def test_a_parameter_of_the_endpoint_with_a_given_name_is_dropped(self):
        """The name is compared after it is decoded, in its own case."""
        url = add_query("https://idp/auth?a=old&%61=enc&A=kept", ["a"], "a=1")

        self.assertEqual(url, "https://idp/auth?A=kept&a=1")
