"""Tests for module oidc.checks: step-up deployment warnings"""

import re

from django.conf import settings
from django.core.checks import Tags, run_checks
from django.test import TestCase, override_settings
from django.utils.module_loading import import_string

from oidc.checks import (
    check_step_up_accepts_no_auth_time,
    check_step_up_demands_fresh_authentication,
    check_step_up_grants_use_a_shared_cache,
    check_step_up_keys_are_known,
    check_step_up_popup_origin_is_set,
    check_step_up_uses_https,
)
from oidc.stepup_rules import STEP_UP_KEYS
from tests.check_fixtures import _LOCMEM, _with_step_up
from tests.stepup_fixtures import KEYCLOAK, README_PATH, SERVERS

_SHARED = {
    "redis": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": "redis://localhost:6379/0",
    },
    "database": {
        "BACKEND": "django.core.cache.backends.db.DatabaseCache",
        "LOCATION": "oidc_test_cache",
    },
}


class TestFreshAuthenticationCheck(TestCase):
    """Tests for check check_step_up_demands_fresh_authentication"""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
    def test_a_zero_max_age_is_silent(self):
        """max_age=0 asks the provider to authenticate the user again."""
        self.assertEqual(check_step_up_demands_fresh_authentication(), [])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"kc": {"STEP_UP": {"MAX_AGE": 600}}}
    )
    def test_a_non_zero_max_age_is_reported(self):
        """Without max_age=0 an already stepped-up session answers from the
        cookie and returns the claim having prompted for nothing."""
        warnings = check_step_up_demands_fresh_authentication()

        self.assertEqual([w.id for w in warnings], ["oidc.W001"])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"kc": {"STEP_UP": {"MAX_AGE": 600}}}
    )
    def test_the_warning_says_what_step_up_then_does(self):
        """An answer from the session carries the old auth_time, and redeem
        refuses it. The warning must name that refusal, and must not say
        that the claim is accepted."""
        [warning] = check_step_up_demands_fresh_authentication()

        self.assertIn("auth_time_stale", warning.msg)
        self.assertIn("REQUIRE_AUTH_TIME", warning.msg)
        self.assertNotIn("still returning the assurance claim", warning.msg)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"kc": {"STEP_UP": {"MAX_AGE": 600}}}
    )
    def test_the_warning_says_a_recent_session_can_pass(self):
        """Redemption refuses only an auth_time at or before the start
        second less AUTH_TIME_SKEW_SECONDS, so a later session passes."""
        [warning] = check_step_up_demands_fresh_authentication()

        self.assertIn("AUTH_TIME_SKEW_SECONDS", warning.msg)
        self.assertIn("A more recent session can pass", warning.msg)
        self.assertNotIn("refuses it with auth_time_stale", warning.msg)

    def test_the_warning_follows_the_value_that_is_sent(self):
        """E003 and the builder refuse a bad ``MAX_AGE``, so no flow sends
        it, and W001 stays silent. Text of digits is sent as it reads."""
        for max_age, warned in ((True, False), (-5, False), ("600", True)):
            servers = {"kc": {"STEP_UP": {"MAX_AGE": max_age}}}
            with (
                self.subTest(max_age=max_age),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                ids = [w.id for w in check_step_up_demands_fresh_authentication()]

                self.assertEqual(ids, ["oidc.W001"] if warned else [])


class _CacheDatabaseRouter:
    """Writes the cache table to ``cache_db``."""

    def db_for_write(self, model, **hints):
        return "cache_db" if model._meta.db_table == "oidc_test_cache" else None


class TestGrantCacheCheck(TestCase):
    """A grant or state written by one process must be readable by the next."""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS, CACHES=_LOCMEM)
    def test_local_memory_with_step_up_is_reported(self):
        """Each process would see only its own grants."""
        warnings = check_step_up_grants_use_a_shared_cache()

        self.assertEqual([w.id for w in warnings], ["oidc.W002"])
        self.assertIn("the database cache", warnings[0].hint)

    def test_the_database_cache_with_atomic_requests_is_reported(self):
        """Each view then runs in a transaction, so ``spend_grant`` refuses
        every grant after the user proves the factor."""
        database_cache = {
            "default": {
                "BACKEND": "django.core.cache.backends.db.DatabaseCache",
                "LOCATION": "oidc_test_cache",
            }
        }
        atomic = {
            alias: {**config, "ATOMIC_REQUESTS": True}
            for alias, config in settings.DATABASES.items()
        }
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=SERVERS, CACHES=database_cache
        ):
            without = check_step_up_grants_use_a_shared_cache()
            with override_settings(DATABASES=atomic):
                warnings = check_step_up_grants_use_a_shared_cache()

        self.assertEqual(without, [])
        self.assertEqual([w.id for w in warnings], ["oidc.W012"])
        self.assertIn("complete a step-up callback", warnings[0].msg)

    def test_the_database_cache_without_autocommit_is_reported(self):
        """With AUTOCOMMIT off, the connection is never in autocommit
        mode, so ``spend_grant`` refuses every grant, as in a transaction.
        Django turns autocommit off for any false value, such as 0 or None.
        A missing AUTOCOMMIT means True."""
        database_cache = {
            "default": {
                "BACKEND": "django.core.cache.backends.db.DatabaseCache",
                "LOCATION": "oidc_test_cache",
            }
        }

        def databases(**options):
            return {
                alias: {**config, "ATOMIC_REQUESTS": False, **options}
                for alias, config in settings.DATABASES.items()
            }

        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=SERVERS, CACHES=database_cache
        ):
            with override_settings(DATABASES=databases(AUTOCOMMIT=True)):
                autocommit = check_step_up_grants_use_a_shared_cache()
            off = []
            for value in (False, 0, None):
                with override_settings(DATABASES=databases(AUTOCOMMIT=value)):
                    off.append((value, check_step_up_grants_use_a_shared_cache()))

        self.assertEqual(autocommit, [])
        for value, warnings in off:
            with self.subTest(AUTOCOMMIT=value):
                self.assertEqual([w.id for w in warnings], ["oidc.W012"])
                self.assertIn(f"AUTOCOMMIT {value!r}", warnings[0].msg)
                self.assertIn("complete a step-up callback", warnings[0].msg)

    def test_atomic_requests_on_a_database_without_the_cache_is_not_reported(
        self,
    ):
        """Only the database that the router picks for the cache table
        matters. Here a router puts the cache on ``cache_db``, which does not
        set ``ATOMIC_REQUESTS``."""
        database_cache = {
            "default": {
                "BACKEND": "django.core.cache.backends.db.DatabaseCache",
                "LOCATION": "oidc_test_cache",
            }
        }
        databases = {
            "default": {**settings.DATABASES["default"], "ATOMIC_REQUESTS": True},
            "cache_db": {**settings.DATABASES["default"], "ATOMIC_REQUESTS": False},
        }
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=SERVERS,
            CACHES=database_cache,
            DATABASES=databases,
        ):
            on_default = check_step_up_grants_use_a_shared_cache()
            with override_settings(DATABASE_ROUTERS=[_CacheDatabaseRouter()]):
                on_cache_db = check_step_up_grants_use_a_shared_cache()

        self.assertEqual([w.id for w in on_default], ["oidc.W012"])
        self.assertEqual(on_cache_db, [])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=SERVERS,
        CACHES={"default": {"BACKEND": "tests.caches.RefusedWriteCache"}},
    )
    def test_a_subclass_of_local_memory_is_reported(self):
        """The backend's class decides, not its dotted path."""
        warnings = check_step_up_grants_use_a_shared_cache()

        self.assertEqual([w.id for w in warnings], ["oidc.W002"])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=SERVERS,
        CACHES={
            "default": {
                "BACKEND": "django.core.cache.backends.filebased.FileBasedCache",
                "LOCATION": "/var/tmp/oidc-unused-cache",
            }
        },
    )
    def test_a_file_based_cache_with_step_up_is_reported(self):
        """Login treats it as local to one host too. Processes on another
        host would see none of these grants."""
        warnings = check_step_up_grants_use_a_shared_cache()

        self.assertEqual([w.id for w in warnings], ["oidc.W002"])

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
    def test_a_shared_cache_is_silent(self):
        """Every process sees the same grants. A backend that does not
        import is also silent, so each one must import."""
        for name, backend in _SHARED.items():
            with (
                self.subTest(name),
                override_settings(CACHES={"default": backend}),
            ):
                import_string(backend["BACKEND"])

                self.assertEqual(check_step_up_grants_use_a_shared_cache(), [])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"login-only": {"STEP_UP": {}}}, CACHES=_LOCMEM
    )
    def test_no_step_up_server_means_the_cache_is_irrelevant(self):
        """Without step-up there are no grants to share."""
        self.assertEqual(check_step_up_grants_use_a_shared_cache(), [])


class TestPopupOriginCheck(TestCase):
    """Without an origin, every step-up popup callback answers with a
    server error. A view can set its own origin, so this is a warning."""

    def test_an_unset_origin_is_reported(self):
        """The default views read the setting."""
        for origin in (None, ""):
            with (
                self.subTest(origin=origin),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_POPUP_ORIGIN=origin
                ),
            ):
                ids = [w.id for w in check_step_up_popup_origin_is_set()]

                self.assertEqual(ids, ["oidc.W004"])

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_POPUP_ORIGIN="")
    def test_the_hint_says_only_a_popup_callback_needs_it(self):
        """A callback that does not answer in a popup does not read the
        origin, so an application without the popup can silence the
        warning."""
        [warning] = check_step_up_popup_origin_is_set()

        self.assertIn("answers in a popup", warning.hint)
        self.assertIn("silence oidc.W004", warning.hint)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_POPUP_ORIGIN="https://app.example"
    )
    def test_a_set_origin_is_silent(self):
        """The oidc.E003 check reports an origin that is set but not usable."""
        self.assertEqual(check_step_up_popup_origin_is_set(), [])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"login-only": {"STEP_UP": {}}},
        STEP_UP_POPUP_ORIGIN=None,
    )
    def test_no_step_up_server_is_silent(self):
        """Only a deployment that uses step-up needs the origin."""
        self.assertEqual(check_step_up_popup_origin_is_set(), [])


class TestAuthTimeOptOutCheck(TestCase):
    """Without auth_time, step-up cannot show that the sign-in is new. The
    browser can change max_age and prompt in the request, so only the
    provider's policy can force a new sign-in."""

    def test_the_opt_out_is_reported(self):
        """The server name is in the message, and the hint names the
        provider's policy."""
        servers = {
            "b2c": _with_step_up(REQUIRE_AUTH_TIME=False)["kc"],
            "kc": KEYCLOAK,
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            [warning] = check_step_up_accepts_no_auth_time()

        self.assertEqual(warning.id, "oidc.W009")
        self.assertIn("for: b2c.", warning.msg)
        self.assertIn("policy", warning.hint)
        # The opt-out applies only to a token with no auth_time.
        self.assertIn("still gets every auth_time check", warning.msg)
        self.assertNotIn("does not apply MAX_AUTH_AGE_SECONDS", warning.msg)

    def test_only_false_is_reported(self):
        """verify_assurance turns off the auth_time check only for False. A
        falsy value such as None or 0 keeps the check, so it is silent."""
        for value in (True, None, 0, ""):
            servers = _with_step_up(REQUIRE_AUTH_TIME=value)
            with (
                self.subTest(value=value),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_accepts_no_auth_time(), [])

    def test_a_block_without_the_setting_is_silent(self):
        """The default requires auth_time."""
        block = {
            key: value
            for key, value in KEYCLOAK["STEP_UP"].items()
            if key != "REQUIRE_AUTH_TIME"
        }
        self.assertTrue(block)
        servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}

        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(check_step_up_accepts_no_auth_time(), [])


#: Each STEP_UP key with a value that step-up accepts.
_EVERY_KEY = {
    **KEYCLOAK["STEP_UP"],
    "AUTH_TIME_SKEW_SECONDS": 0,
    "PROMPT": "login",
    "REQUIRE_VERIFIED_EMAIL": True,
    "STATE_TTL_SECONDS": 300,
    "SUBJECT_FIELD": "email",
}


class TestUnknownKeysCheck(TestCase):
    """Tests for check check_step_up_keys_are_known"""

    def test_every_key_that_step_up_reads_is_silent(self):
        """The positive half of the test below."""
        self.assertEqual(set(_EVERY_KEY), STEP_UP_KEYS)
        servers = {"kc": {**KEYCLOAK, "STEP_UP": _EVERY_KEY}}

        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(check_step_up_keys_are_known(), [])

    def test_a_key_that_step_up_does_not_read_is_reported(self):
        """A misspelled key leaves its default in effect. The warning names
        the server and each key, also a key that is not text."""
        block = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIM": False, 1: "x"}
        servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}

        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            warnings = check_step_up_keys_are_known()

        self.assertEqual([w.id for w in warnings], ["oidc.W010"])
        self.assertIn("kc (1, 'REQUIRE_AUTH_TIM')", warnings[0].msg)

    def test_the_readme_lists_each_key(self):
        """The hint sends the reader to the README table of STEP_UP keys."""
        readme = README_PATH.read_text(encoding="utf-8")
        start = readme.index("| Key | Meaning |")
        table = readme[start : readme.index("\n\n", start)]

        rows = re.findall(r"^\| (`[A-Z_]+`(?:, `[A-Z_]+`)*) \|", table, re.MULTILINE)
        named = {key for row in rows for key in re.findall(r"`([A-Z_]+)`", row)}
        self.assertEqual(named, STEP_UP_KEYS)


def _over_http(host: str, port: str = "") -> dict:
    """A step-up server whose URLs all use http with ``host``."""
    base = f"http://{host}{port}"
    return {
        "kc": {
            **KEYCLOAK,
            "AUTHORIZATION_ENDPOINT": f"{base}/realms/r/protocol/openid-connect/auth",
            "TOKEN_ENDPOINT": f"{base}/realms/r/protocol/openid-connect/token",
            "JWKS_ENDPOINT": f"{base}/realms/r/protocol/openid-connect/certs",
            "ISSUER": [KEYCLOAK["ISSUER"], f"{base}/realms/r"],
            "STEP_UP": {**KEYCLOAK["STEP_UP"], "REDIRECT_URI": f"{base}/stepup/cb"},
        }
    }


class TestPlainHttpCheck(TestCase):
    """Tests for check check_step_up_uses_https"""

    def test_https_and_a_loopback_host_are_silent(self):
        """The positive half of the test below. http is accepted for a host
        on this machine."""
        for name, servers in (
            ("https", SERVERS),
            ("localhost", _over_http("localhost", ":8080")),
            ("127.0.0.1", _over_http("127.0.0.1")),
            ("127.8.9.10", _over_http("127.8.9.10", ":8080")),
            ("::1", _over_http("[::1]", ":8080")),
        ):
            with (
                self.subTest(name),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_uses_https(), [])

    def test_plain_http_to_another_host_warns(self):
        """The warning names the server and each setting, and an ISSUER
        list counts each item."""
        for host in ("kc.example", "10.0.0.5", "[fe80::1]", "localhost.example"):
            with (
                self.subTest(host=host),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=_over_http(host)),
            ):
                warnings = check_step_up_uses_https()

                self.assertEqual([w.id for w in warnings], ["oidc.W011"])
                self.assertIn(
                    "kc (AUTHORIZATION_ENDPOINT, TOKEN_ENDPOINT, JWKS_ENDPOINT, "
                    "ISSUER, STEP_UP['REDIRECT_URI'])",
                    warnings[0].msg,
                )

    def test_one_plain_http_url_warns(self):
        """A scheme in upper case is still http."""
        for setting in ("TOKEN_ENDPOINT", "JWKS_ENDPOINT"):
            server = {**KEYCLOAK, setting: KEYCLOAK[setting].replace("https", "HTTP")}
            with (
                self.subTest(setting=setting),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": server}),
            ):
                warnings = check_step_up_uses_https()

                self.assertEqual([w.id for w in warnings], ["oidc.W011"])
                self.assertIn(f"kc ({setting})", warnings[0].msg)

    def test_a_plain_http_popup_origin_warns(self):
        """The callback posts the grant to the opener, so an http opener on
        another host lets a network attacker read the grant."""
        for origin, expected in (
            ("http://app.example", ["oidc.W011"]),
            ("HTTP://10.0.0.5:3000", ["oidc.W011"]),
            ("https://app.example", []),
            ("http://localhost:3000", []),
            ("http://127.0.0.1", []),
        ):
            with (
                self.subTest(origin=origin),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_POPUP_ORIGIN=origin
                ),
            ):
                warnings = check_step_up_uses_https()

                self.assertEqual([w.id for w in warnings], expected)
                if expected:
                    self.assertIn("STEP_UP_POPUP_ORIGIN", warnings[0].msg)
                    self.assertIn("grant", warnings[0].msg)

    def test_a_plain_http_popup_origin_without_step_up_is_silent(self):
        """No step-up block, so no grant goes to the opener."""
        login_only = {k: v for k, v in KEYCLOAK.items() if k != "STEP_UP"}
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS={"login": login_only},
            STEP_UP_POPUP_ORIGIN="http://app.example",
        ):
            self.assertEqual(check_step_up_uses_https(), [])

    def test_a_server_without_step_up_is_not_checked(self):
        """Only step-up sends its code exchange to these URLs. A URL that
        is not valid is the error oidc.E003, not this warning."""
        login_only = {k: v for k, v in _over_http("kc.example")["kc"].items()}
        login_only.pop("STEP_UP")
        for name, servers in (
            ("login only", {"login": login_only}),
            ("not a URL", {"kc": {**KEYCLOAK, "TOKEN_ENDPOINT": "http://"}}),
            ("not text", {"kc": {**KEYCLOAK, "ISSUER": 7}}),
        ):
            with (
                self.subTest(name),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_uses_https(), [])


class TestCheckTextNamesNoCallbackApi(TestCase):
    """A check tells what a step-up callback must do, and names no class
    or method."""

    def test_the_warnings_name_no_callback_class_or_method(self):
        """Each warning that tells what a callback must do is raised, and
        its text names none of the callback names."""
        two_issuers = ["https://a.example/v2.0", "https://b.example/v2.0"]
        cases = {
            "oidc.W004": ({"kc": KEYCLOAK}, {"STEP_UP_POPUP_ORIGIN": ""}),
            "oidc.W005": (_with_step_up(SUBJECT_FIELD="no_such_field"), {}),
            "oidc.W006": (_with_step_up(REQUIRE_VERIFIED_EMAIL=False), {}),
            "oidc.W011": (_with_step_up(REDIRECT_URI="http://app.example/cb"), {}),
            "oidc.W013": ({"kc": {**KEYCLOAK, "ISSUER": two_issuers}}, {}),
        }
        names = (
            "StepUpCallbackMixin",
            "stepup_viewsets",
            "complete_step_up",
            "expected_subject",
            "step_up_popup_",
        )
        for warning_id, (servers, extra) in cases.items():
            with (
                self.subTest(warning_id),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=servers, CACHES=_LOCMEM, **extra
                ),
            ):
                warnings = {w.id: w for w in run_checks(tags=[Tags.security])}
                self.assertIn(warning_id, warnings)
                text = f"{warnings[warning_id].msg} {warnings[warning_id].hint}"
                for name in names:
                    self.assertNotIn(name, text)
