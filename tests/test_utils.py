"""Tests for module oidc.utils"""

import enum
import math
import time
import traceback
import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.cache.backends.dummy import DummyCache
from django.core.cache.backends.locmem import LocMemCache
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.test import TestCase, TransactionTestCase
from django.test.utils import override_settings

import jwt
from rest_framework.test import APIRequestFactory

from oidc.utils import (
    CacheWriteFailed,
    add_query,
    add_to_cache,
    authenticate_sso,
    cache_is_in_a_transaction,
    cache_problems,
    default_cache_is,
    email_claim_is_unverified,
    get_login_query_param_allowlist,
    has_passed,
    is_safe_login_redirect,
    is_token,
    new_token,
    parse_bounded_int,
    plain_text,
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

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={"JWT_SECRET_KEY": "abc"}
    )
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

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={"JWT_SECRET_KEY": "abc"}
    )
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
                token = jwt.encode({"email": value, "exp": exp}, "abc", algorithm="HS256")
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

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"default": {"CLIENT_ID": "client"}}
    )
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
            is_safe_login_redirect(
                "javascript:alert(1)", "default", self._request()
            )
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


class TestParseBoundedInt(TestCase):
    """The one reading of every step-up time setting and of the PKCE
    verifier length."""

    def test_the_range_is_inclusive(self):
        """Both ends are valid values."""
        self.assertEqual(parse_bounded_int(1, 60), 1)
        self.assertEqual(parse_bounded_int(60, 60), 60)
        self.assertEqual(parse_bounded_int(0, 60, minimum=0), 0)
        self.assertIsNone(parse_bounded_int(0, 60))
        self.assertIsNone(parse_bounded_int(61, 60))

    def test_text_of_ascii_digits_is_read_as_the_int(self):
        """Settings often come from the environment."""
        self.assertEqual(parse_bounded_int("60", 60), 60)
        self.assertEqual(parse_bounded_int("000300", 600), 300)
        self.assertEqual(parse_bounded_int("0" * 5000 + "60", 600), 60)

    def test_anything_else_is_not_a_whole_number(self):
        """``int()`` accepts padding, underscores and other scripts' digits,
        and raises for text of more than 4300 digits."""
        for value in (
            " 60",
            "6_0",
            "\uff16\uff10",
            "\u00b2",
            "-1",
            "9" * 5000,
            True,
            1.5,
            None,
            [60],
        ):
            with self.subTest(value=value):
                self.assertIsNone(parse_bounded_int(value, 86400))

    def test_an_enum_member_is_read_as_a_plain_int(self):
        """urlencode sends str() of the value, and str() gives "Seconds.TEN"
        for a member of an enum that mixes in int."""

        class Seconds(int, enum.Enum):
            TEN = 10

        seconds = parse_bounded_int(Seconds.TEN, 60)

        self.assertEqual(str(Seconds.TEN), "Seconds.TEN")
        self.assertEqual(seconds, 10)
        self.assertIs(type(seconds), int)


_DUMMY = "django.core.cache.backends.dummy.DummyCache"
_LOCMEM = "django.core.cache.backends.locmem.LocMemCache"


class TestDefaultCacheIs(TestCase):
    """Tests for function default_cache_is"""

    def test_the_backend_class_or_a_subclass_matches(self):
        """A subclass of the backend, such as a project's own cache, is
        that backend."""
        for backend in (_LOCMEM, "tests.caches.RefusedWriteCache"):
            with (
                self.subTest(backend=backend),
                override_settings(CACHES={"default": {"BACKEND": backend}}),
            ):
                self.assertTrue(default_cache_is(LocMemCache))
                self.assertTrue(default_cache_is((DummyCache, LocMemCache)))
                self.assertFalse(default_cache_is(DummyCache))

    def test_a_backend_that_cannot_be_imported_matches_nothing(self):
        """A missing, blank or wrong path is not a cache of any class, and
        neither is a CACHES or CACHES['default'] that is not a mapping."""
        for caches in (
            {},
            ["default"],
            {"default": None},
            {"default": "redis"},
            {"default": {}},
            {"default": {"BACKEND": ""}},
            {"default": {"BACKEND": "no.such.Backend"}},
        ):
            with self.subTest(caches=caches), override_settings(CACHES=caches):
                self.assertFalse(default_cache_is(LocMemCache))

    def test_a_backend_path_that_is_not_text_matches_nothing(self):
        """A backend of None, False or an int is a wrong path, not an
        error."""
        for backend in (None, False, 0, 1):
            with (
                self.subTest(backend=backend),
                override_settings(CACHES={"default": {"BACKEND": backend}}),
            ):
                self.assertFalse(default_cache_is(LocMemCache))


class TestCacheProblems(TestCase):
    """Tests for function cache_problems"""

    def test_a_cache_that_stores_and_waits_has_no_problem(self):
        """The local-memory cache stores each entry and confirms it."""
        for options in (None, {}, {"default_noreply": False}, ["default_noreply"]):
            caches = {"default": {"BACKEND": _LOCMEM, "OPTIONS": options}}
            with self.subTest(options=options), override_settings(CACHES=caches):
                self.assertEqual(cache_problems(), [])

    def test_a_cache_that_does_not_wait_for_replies_is_a_problem(self):
        """pymemcache reports success with ``default_noreply`` and does not
        wait for the server."""
        caches = {"default": {"BACKEND": _LOCMEM, "OPTIONS": {"default_noreply": 1}}}
        with override_settings(CACHES=caches):
            self.assertEqual(
                cache_problems(),
                ["CACHES['default'] must not set OPTIONS['default_noreply']"],
            )

    def test_pylibmc_behaviors_without_replies_are_a_problem(self):
        """pylibmc's ``_noreply`` reports success for a delete that the server
        did not confirm, and ``buffer_requests`` reports one that it has not
        sent. Both are refused."""
        for name in ("_noreply", "buffer_requests"):
            for value, expected in ((True, 1), (False, 0)):
                options = {"behaviors": {name: value}}
                caches = {"default": {"BACKEND": _LOCMEM, "OPTIONS": options}}
                with self.subTest(name=name, value=value):
                    with override_settings(CACHES=caches):
                        problems = cache_problems()

                    self.assertEqual(len(problems), expected, problems)
                    if expected:
                        self.assertIn(name, problems[0])

    def test_a_dummy_cache_is_a_problem(self):
        """The dummy cache reports success and stores nothing."""
        with override_settings(CACHES={"default": {"BACKEND": _DUMMY}}):
            self.assertEqual(
                cache_problems(),
                ["CACHES['default'] must store entries, not be a DummyCache"],
            )

    def test_each_problem_is_reported(self):
        """A dummy cache with ``default_noreply`` has two problems."""
        caches = {"default": {"BACKEND": _DUMMY, "OPTIONS": {"default_noreply": True}}}
        with override_settings(CACHES=caches):
            self.assertEqual(len(cache_problems()), 2)


class TestAddToCache(TestCase):
    """Every way a write can fail reaches the caller as CacheWriteFailed."""

    def setUp(self):
        cache.clear()

    def test_a_new_entry_is_stored(self):
        """The success case, so the failure cases below are not the only
        outcome."""
        add_to_cache("new-key", "value", 60, "step-up grant")

        self.assertEqual(cache.get("new-key"), "value")

    def test_an_entry_that_exists_is_a_failed_write(self):
        """add stores only a new key, so the caller's entry was not stored."""
        cache.set("taken-key", "first", 60)

        with self.assertRaises(CacheWriteFailed):
            add_to_cache("taken-key", "second", 60, "step-up grant")
        self.assertEqual(cache.get("taken-key"), "first")

    @override_settings(
        CACHES={"default": {"BACKEND": "tests.caches.RefusedWriteCache"}}
    )
    def test_a_refused_write_is_a_failed_write(self):
        """Redis and Memcached report a refused write as False."""
        with self.assertRaises(CacheWriteFailed):
            add_to_cache("new-key", "value", 60, "step-up grant")

    def test_a_confirmed_write_is_not_read_back(self):
        """A read can go to a replica that does not have the entry yet, as
        with a database cache behind a primary and replica router. So the
        result of add is trusted, and a read that fails does not refuse the
        write."""
        with patch(
            "oidc.utils.cache.get", side_effect=ConnectionError("replica")
        ) as read:
            add_to_cache("new-key", "value", 60, "step-up grant")

        read.assert_not_called()
        self.assertEqual(cache.get("new-key"), "value")

    @override_settings(CACHES={"default": {"BACKEND": "tests.caches.UnreachableCache"}})
    def test_a_backend_error_is_logged_without_its_message(self):
        """The message names the key, and a step-up state key contains the
        state."""
        with self.assertLogs("oidc.utils", "ERROR") as logs:
            with self.assertRaises(CacheWriteFailed) as raised:
                add_to_cache("secret-key", True, 60, "step-up state")

        self.assertEqual(
            logs.output,
            ["ERROR:oidc.utils:could not store the step-up state (ConnectionError)"],
        )
        self.assertEqual([record.exc_info for record in logs.records], [None])
        self.assertNotIn("secret-key", str(raised.exception))
        # Python always keeps the backend error as the context. Only
        # "from None" stops a traceback from printing it.
        self.assertIsInstance(raised.exception.__context__, ConnectionError)
        self.assertTrue(raised.exception.__suppress_context__)
        printed = "".join(traceback.format_exception(raised.exception))
        self.assertNotIn("secret-key", printed)


class TestPlainText(TestCase):
    """Tests for function plain_text"""

    def test_an_enum_member_gives_its_value(self):
        """str() gives "Level.GOLD" for a member of an enum that mixes in
        str, though the member equals "gold"."""

        class Level(str, enum.Enum):
            GOLD = "gold"

        class Rank(int, enum.Enum):
            TWO = 2

        self.assertEqual(str(Level.GOLD), "Level.GOLD")
        self.assertEqual(plain_text(Level.GOLD), "gold")
        self.assertIs(type(plain_text(Level.GOLD)), str)
        self.assertEqual(plain_text(Rank.TWO), "2")

    def test_other_values_give_their_text(self):
        """The positive half: text, ints and UUIDs keep the text that str()
        gives."""
        value = uuid.uuid4()
        for item, expected in (("gold", "gold"), (2, "2"), (value, str(value))):
            with self.subTest(item=item):
                self.assertEqual(plain_text(item), expected)

    def test_a_bool_is_refused(self):
        """Python treats True as 1, so a bool would read as the text "1"
        and could stand for a level or a user id by accident."""
        self.assertEqual(plain_text(1), "1")
        for value in (True, False):
            with self.subTest(value=value), self.assertRaises(TypeError):
                plain_text(value)


class TestHasPassed(TestCase):
    """Tests for function has_passed"""

    def test_a_future_deadline_has_not_passed(self):
        """The positive half of the checks below. An entry with time left
        stays valid."""
        self.assertFalse(has_passed(time.time() + 60))

    def test_a_past_or_unusable_deadline_has_passed(self):
        """An unusable deadline cannot show that an entry is still valid."""
        for deadline in (time.time() - 1, None, True, "9999999999", float("nan")):
            with self.subTest(deadline=deadline):
                self.assertTrue(has_passed(deadline))

    def test_a_deadline_equal_to_now_has_passed(self):
        """An entry is valid only before its deadline, not at it."""
        deadline = 1_700_000_000.0

        with patch("oidc.utils.time.time", return_value=deadline):
            passed = has_passed(deadline)

        self.assertTrue(passed)

    def test_an_infinite_deadline_has_passed(self):
        """A deadline that never comes would make an entry valid forever."""
        for deadline in (math.inf, -math.inf):
            with self.subTest(deadline=deadline):
                self.assertTrue(has_passed(deadline))

    def test_an_int_too_large_for_a_float_has_passed(self):
        """JSON decodes a 400-digit number as an int, and isfinite() raises
        for it. Such a deadline is as unusable as an infinite one."""
        for deadline in (10**400, -(10**400)):
            with self.subTest(deadline=deadline):
                self.assertTrue(has_passed(deadline))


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


class CacheIsInATransactionTestCase(TransactionTestCase):
    """Tests for function cache_is_in_a_transaction"""

    _DATABASE_CACHE = {
        "default": {
            "BACKEND": "django.core.cache.backends.db.DatabaseCache",
            "LOCATION": "oidc_test_cache",
        }
    }

    def test_the_database_cache_is_in_a_transaction_only_in_an_atomic_block(self):
        """Outside a block, each write commits at once."""
        with override_settings(CACHES=self._DATABASE_CACHE):
            outside = cache_is_in_a_transaction()
            with transaction.atomic():
                inside = cache_is_in_a_transaction()

        self.assertFalse(outside)
        self.assertTrue(inside)

    def test_another_cache_is_never_in_a_transaction(self):
        """A rollback does not change the local-memory cache."""
        with transaction.atomic():
            self.assertFalse(cache_is_in_a_transaction())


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
