"""Tests for module oidc.checks"""

from types import SimpleNamespace
from unittest.mock import patch

from django.conf import global_settings, settings
from django.core.checks import run_checks
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import resolve
from django.utils.module_loading import import_string

from oidc.checks import (
    check_request_mode,
    check_step_up_accepts_no_auth_time,
    check_step_up_configuration,
    check_step_up_demands_fresh_authentication,
    check_step_up_email_is_verified,
    check_step_up_grants_use_a_shared_cache,
    check_step_up_popup_origin_is_set,
    check_step_up_subject_field_exists,
    check_step_up_subject_is_not_a_username,
)
from oidc.stepup import subject_binding
from tests.stepup_fixtures import KEYCLOAK, SERVERS

BODY_MODE_SERVERS = {
    "modern": {"REQUEST_MODE": "form_post"},
    "default": {},
}
MIXED_MODE_SERVERS = {
    "legacy": {"REQUEST_MODE": "query"},
    "partner": {"REQUEST_MODE": "query"},
    **BODY_MODE_SERVERS,
}


def request_mode_warnings():
    """Messages of the oidc.W003 warnings the configured settings raise"""
    return [m.msg for m in run_checks() if m.id == "oidc.W003"]


class RequestModeCheckTestCase(SimpleTestCase):
    """Tests for the REQUEST_MODE system check"""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=MIXED_MODE_SERVERS)
    def test_query_request_mode_warns(self):
        """Each auth server in query mode gets a warning"""
        warnings = request_mode_warnings()

        self.assertEqual(len(warnings), 2)
        self.assertIn("legacy", warnings[0])
        self.assertIn("partner", warnings[1])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "broken": "not a dict",
            "legacy": {"REQUEST_MODE": "query"},
        }
    )
    def test_a_server_that_is_not_a_dict_is_skipped(self):
        """A check that raises takes every other check down with it. The
        other servers are still checked."""
        warnings = check_request_mode(None)

        self.assertEqual([w.id for w in warnings], ["oidc.W003"])
        self.assertIn("legacy", warnings[0].msg)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=None)
    def test_unset_auth_servers_do_not_crash_checks(self):
        """An unset auth server setting raises no warning and no error"""
        self.assertEqual(request_mode_warnings(), [])


_LOCMEM = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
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

    def test_the_warning_follows_the_value_that_is_sent(self):
        """A bad ``MAX_AGE`` is sent as 0, so it forces the prompt. Text of
        digits is sent as it reads."""
        for max_age, warned in ((True, False), (-5, False), ("600", True)):
            servers = {"kc": {"STEP_UP": {"MAX_AGE": max_age}}}
            with (
                self.subTest(max_age=max_age),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                ids = [w.id for w in check_step_up_demands_fresh_authentication()]

                self.assertEqual(ids, ["oidc.W001"] if warned else [])


class TestGrantCacheCheck(TestCase):
    """A grant or state written by one process must be readable by the next."""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS, CACHES=_LOCMEM)
    def test_local_memory_with_step_up_is_reported(self):
        """Each process would see only its own grants."""
        warnings = check_step_up_grants_use_a_shared_cache()

        self.assertEqual([w.id for w in warnings], ["oidc.W002"])
        self.assertIn("the database cache", warnings[0].hint)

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
    """Without an origin, every step-up callback answers with a server
    error. A view can set its own origin, so this is a warning."""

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
        """complete_step_up does not read the origin, so an application
        without the popup can silence the warning."""
        [warning] = check_step_up_popup_origin_is_set()

        self.assertIn("step_up_popup_callback", warning.hint)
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


def _with_step_up(**overrides):
    return {"kc": {**KEYCLOAK, "STEP_UP": {**KEYCLOAK["STEP_UP"], **overrides}}}


class TestStepUpConfigurationCheck(TestCase):
    """Settings that would otherwise fail only after the user has proved a
    factor at the provider, or crash the callback, are refused at startup."""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
    def test_a_complete_configuration_is_silent(self):
        """The step-up callback is its own route, so it is not refused."""
        self.assertEqual(check_step_up_configuration(), [])

    def test_a_callback_beside_the_login_one_is_accepted(self):
        """Only the login route is refused, not every path on its host."""
        for uri in (
            "http://localhost:8000/stepup/callback",
            "https://app.example/oidc/kc/step-up",
        ):
            with (
                self.subTest(uri=uri),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=_with_step_up(REDIRECT_URI=uri)
                ),
            ):
                self.assertEqual(check_step_up_configuration(), [])

    def test_an_unusable_popup_origin_is_an_error(self):
        """The popup could not return the result, after the user proved a
        factor. An unset origin is not checked: a view can set its own."""
        for origin, refused in (
            ("https://app.example", False),
            ("http://localhost:3000/path", False),
            ("", False),
            (None, False),
            ("*", True),
            ("app.example", True),
            ("javascript:alert(1)", True),
        ):
            with (
                self.subTest(origin=origin),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_POPUP_ORIGIN=origin
                ),
            ):
                ids = [e.id for e in check_step_up_configuration()]

                self.assertEqual(ids, ["oidc.E003"] if refused else [])

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"login": {"CLIENT_ID": "c"}})
    def test_a_bad_popup_origin_without_step_up_is_ignored(self):
        """Only a deployment that uses step-up needs the origin."""
        with override_settings(STEP_UP_POPUP_ORIGIN="*"):
            self.assertEqual(check_step_up_configuration(), [])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=SERVERS,
        CACHES={"default": {"BACKEND": "django.core.cache.backends.dummy.DummyCache"}},
    )
    def test_a_cache_that_stores_nothing_is_an_error(self):
        """Every step-up would fail after the user proves a factor."""
        self.assertEqual([e.id for e in check_step_up_configuration()], ["oidc.E003"])

    def test_each_misconfiguration_is_an_error(self):
        """One error for each, so a problem in one setting cannot hide
        behind another."""
        broken = {
            "a STEP_UP that is not a dict": {"kc": {**KEYCLOAK, "STEP_UP": True}},
            "no REDIRECT_URI": _with_step_up(REDIRECT_URI=None),
            "a bool REDIRECT_URI": _with_step_up(REDIRECT_URI=True),
            "a padded REDIRECT_URI": _with_step_up(
                REDIRECT_URI="https://app.example/stepup/callback\n"
            ),
            "an unparsable REDIRECT_URI": _with_step_up(REDIRECT_URI="https://[app/cb"),
            "the login REDIRECT_URI with its default port": {
                "kc": {
                    **KEYCLOAK,
                    # A path this project does not route, so only the
                    # comparison with the login URI can catch it.
                    "REDIRECT_URI": "https://app.example/auth/done",
                    "STEP_UP": {
                        **KEYCLOAK["STEP_UP"],
                        "REDIRECT_URI": "https://app.example:443/auth/done",
                    },
                }
            },
            "a path below the login callback": _with_step_up(
                REDIRECT_URI="https://app.example/oidc/kc/callback/step-up"
            ),
            "the login callback with a query": _with_step_up(
                REDIRECT_URI="https://app.example/oidc/kc/callback?step_up=1"
            ),
            "another server's login callback": _with_step_up(
                REDIRECT_URI="https://app.example/oidc/azure/callback"
            ),
            "a blank REDIRECT_URI": _with_step_up(REDIRECT_URI="  "),
            "no TOKEN_ENDPOINT": {
                "kc": {
                    **{k: v for k, v in KEYCLOAK.items() if k != "TOKEN_ENDPOINT"},
                    "STEP_UP": KEYCLOAK["STEP_UP"],
                }
            },
            "a TOKEN_ENDPOINT with no scheme": {
                "kc": {**_with_step_up()["kc"], "TOKEN_ENDPOINT": "kc.example/token"}
            },
            "a relative TOKEN_ENDPOINT": {
                "kc": {**_with_step_up()["kc"], "TOKEN_ENDPOINT": "/token"}
            },
            "no AUTHORIZATION_ENDPOINT": {
                "kc": {
                    **{
                        k: v
                        for k, v in KEYCLOAK.items()
                        if k != "AUTHORIZATION_ENDPOINT"
                    },
                    "STEP_UP": KEYCLOAK["STEP_UP"],
                }
            },
            "a relative AUTHORIZATION_ENDPOINT": {
                "kc": {**_with_step_up()["kc"], "AUTHORIZATION_ENDPOINT": "/authorize"}
            },
            "an AUTHORIZATION_ENDPOINT with no scheme": {
                "kc": {
                    **_with_step_up()["kc"],
                    "AUTHORIZATION_ENDPOINT": "kc.example/auth",
                }
            },
            "a padded AUTHORIZATION_ENDPOINT": {
                "kc": {
                    **_with_step_up()["kc"],
                    "AUTHORIZATION_ENDPOINT": "https://kc.example/auth ",
                }
            },
            "an AUTHORIZATION_ENDPOINT with credentials": {
                "kc": {
                    **_with_step_up()["kc"],
                    "AUTHORIZATION_ENDPOINT": "https://user:pass@kc.example/auth",
                }
            },
            "an AUTHORIZATION_ENDPOINT with a space in the host": {
                "kc": {
                    **_with_step_up()["kc"],
                    "AUTHORIZATION_ENDPOINT": "https://k c.example/auth",
                }
            },
            "a TOKEN_ENDPOINT with credentials": {
                "kc": {
                    **_with_step_up()["kc"],
                    "TOKEN_ENDPOINT": "https://user:pass@kc.example/token",
                }
            },
            "a REDIRECT_URI with a fragment": _with_step_up(
                REDIRECT_URI="https://app.example/stepup/callback#done"
            ),
            "a REDIRECT_URI with an empty fragment": _with_step_up(
                REDIRECT_URI="https://app.example/stepup/callback#"
            ),
            "a relative REDIRECT_URI": _with_step_up(REDIRECT_URI="/stepup/callback"),
            "a REDIRECT_URI with another scheme": _with_step_up(
                REDIRECT_URI="javascript://app.example/stepup/callback"
            ),
            "the login REDIRECT_URI": _with_step_up(
                REDIRECT_URI=KEYCLOAK["REDIRECT_URI"]
            ),
            "the login REDIRECT_URI spelled differently": _with_step_up(
                REDIRECT_URI="HTTPS://App.Example/oidc/kc/callback"
            ),
            "no CLAIM": _with_step_up(CLAIM=""),
            "a list CLAIM": _with_step_up(CLAIM=["acr"]),
            "a list SUBJECT_CLAIM": _with_step_up(SUBJECT_CLAIM=["email"]),
            "an empty SUBJECT_CLAIM": _with_step_up(SUBJECT_CLAIM=""),
            "a list SUBJECT_FIELD": _with_step_up(SUBJECT_FIELD=["email"]),
            "a padded CLAIM": _with_step_up(CLAIM="acr "),
            "a blank SUBJECT_CLAIM": _with_step_up(SUBJECT_CLAIM="  "),
            "a bool PROMPT": _with_step_up(PROMPT=True),
            "a padded PROMPT": _with_step_up(PROMPT=" login"),
            "a PROMPT of none": _with_step_up(PROMPT="none"),
            "a PROMPT that includes none": _with_step_up(PROMPT="login none"),
            "no SATISFIED_BY": _with_step_up(SATISFIED_BY=[]),
            "a string SATISFIED_BY": _with_step_up(SATISFIED_BY="gold"),
            "an int SATISFIED_BY": _with_step_up(SATISFIED_BY=2),
            "a generator SATISFIED_BY": _with_step_up(
                SATISFIED_BY=(level for level in ["gold"])
            ),
            "a dict SATISFIED_BY": _with_step_up(SATISFIED_BY={"gold": True}),
            "a SATISFIED_BY nothing can match": _with_step_up(
                SATISFIED_BY=[None, True, 2.0]
            ),
            "a blank SATISFIED_BY level": _with_step_up(SATISFIED_BY=[""]),
            "a SATISFIED_BY level with a space": _with_step_up(
                SATISFIED_BY=["gold silver"]
            ),
            "a SATISFIED_BY with one invalid level": _with_step_up(
                SATISFIED_BY=["gold", None]
            ),
            "a MAX_AUTH_AGE_SECONDS that is not a number": _with_step_up(
                MAX_AUTH_AGE_SECONDS="5 min"
            ),
            "a MAX_AUTH_AGE_SECONDS over a day": _with_step_up(
                MAX_AUTH_AGE_SECONDS=10**12
            ),
            "a percent-encoded login callback": _with_step_up(
                REDIRECT_URI="https://app.example/oidc/k%63/callback"
            ),
            "a path that the login route also matches": _with_step_up(
                REDIRECT_URI="https://app.example/oidc/kc/callbackfoo"
            ),
            "a zero MAX_AUTH_AGE_SECONDS": _with_step_up(MAX_AUTH_AGE_SECONDS=0),
            "a bool MAX_AUTH_AGE_SECONDS": _with_step_up(MAX_AUTH_AGE_SECONDS=True),
            "a MAX_AGE that is not a number": _with_step_up(MAX_AGE="zero"),
            "a MAX_AGE over a day": _with_step_up(MAX_AGE=10**5),
            "a false MAX_AGE": _with_step_up(MAX_AGE=False),
            "a negative MAX_AGE": _with_step_up(MAX_AGE=-1),
            "a null REQUIRE_AUTH_TIME": _with_step_up(REQUIRE_AUTH_TIME=None),
            "a text REQUIRE_AUTH_TIME": _with_step_up(REQUIRE_AUTH_TIME="false"),
            "a null REQUIRE_VERIFIED_EMAIL": _with_step_up(REQUIRE_VERIFIED_EMAIL=None),
            "an AUTH_TIME_SKEW_SECONDS that is not a number": _with_step_up(
                AUTH_TIME_SKEW_SECONDS="5s"
            ),
            "an AUTH_TIME_SKEW_SECONDS as long as the age limit": _with_step_up(
                AUTH_TIME_SKEW_SECONDS=300, MAX_AUTH_AGE_SECONDS=300
            ),
            "a negative AUTH_TIME_SKEW_SECONDS": _with_step_up(
                AUTH_TIME_SKEW_SECONDS=-1
            ),
            "a bool AUTH_TIME_SKEW_SECONDS": _with_step_up(AUTH_TIME_SKEW_SECONDS=True),
            "a zero STATE_TTL_SECONDS": _with_step_up(STATE_TTL_SECONDS=0),
            "a STATE_TTL_SECONDS over a day": _with_step_up(STATE_TTL_SECONDS=86401),
            "a STATE_TTL_SECONDS that is not a number": _with_step_up(
                STATE_TTL_SECONDS="5 min"
            ),
            "a bool STATE_TTL_SECONDS": _with_step_up(STATE_TTL_SECONDS=True),
        }
        for case, servers in broken.items():
            with (
                self.subTest(case),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(
                    [e.id for e in check_step_up_configuration()], ["oidc.E003"]
                )

    def test_endpoints_with_a_port_and_a_path_are_accepted(self):
        """The counterpart of the endpoint cases in the test above."""
        servers = {
            "kc": {
                **_with_step_up()["kc"],
                "AUTHORIZATION_ENDPOINT": "https://kc.example:8443/realms/r/auth",
                "TOKEN_ENDPOINT": "http://10.0.0.5:8080/realms/r/token",
            }
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(check_step_up_configuration(), [])

    def test_a_pkce_verifier_length_outside_the_rfc_range_is_an_error(self):
        """RFC 7636 4.1 allows 43 to 128 characters, and step-up always uses
        PKCE. The default, with the setting unset, is accepted. A server
        with no STEP_UP block uses the length only for login, so it is not
        checked here."""
        self.assertNotIn("PKCE_CODE_VERIFIER_LENGTH", KEYCLOAK)
        for length, refused in (
            (None, False),
            (42, True),
            (43, False),
            (128, False),
            (129, True),
            (0, True),
            (32, True),
            (True, True),
            ("64", True),
            (64.0, True),
        ):
            server = {**KEYCLOAK}
            if length is not None:
                server["PKCE_CODE_VERIFIER_LENGTH"] = length
            with (
                self.subTest(length=length),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": server}),
            ):
                errors = check_step_up_configuration()

                self.assertEqual(
                    [e.id for e in errors], ["oidc.E003"] if refused else []
                )
                if refused:
                    self.assertIn("PKCE_CODE_VERIFIER_LENGTH", errors[0].msg)
        login_only = {k: v for k, v in KEYCLOAK.items() if k != "STEP_UP"}
        servers = {"login": {**login_only, "PKCE_CODE_VERIFIER_LENGTH": 32}}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(check_step_up_configuration(), [])

    def test_an_endpoint_query_that_sets_a_request_parameter_is_an_error(self):
        """The provider would apply prompt=none from the query and refuse
        every step-up, or read a request object and ignore the parameters
        that step-up sends. The error names the parameter. A query of other
        parameters, such as a B2C user flow and the claims that step-up
        merges, is accepted."""
        base = "https://b2c.example/authorize"
        for query, refused in (
            ("p=B2C_1_mfa&claims=%7B%22id_token%22%3A%7B%7D%7D", None),
            ("prompt=none", "prompt"),
            ("request_uri=x", "request_uri"),
            ("p=B2C_1_mfa&client_id=app", "client_id"),
        ):
            servers = {
                "kc": {
                    **_with_step_up()["kc"],
                    "AUTHORIZATION_ENDPOINT": f"{base}?{query}",
                }
            }
            with (
                self.subTest(query=query),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                errors = check_step_up_configuration()

                self.assertEqual(
                    [e.id for e in errors], ["oidc.E003"] if refused else []
                )
                if refused:
                    self.assertIn(refused, errors[0].msg)
                    self.assertIn("AUTHORIZATION_ENDPOINT", errors[0].msg)

    @override_settings(
        ROOT_URLCONF="tests.step_up_route_urls",
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(
            REDIRECT_URI="https://app.example/oidc/kc/callback/step-up/"
        ),
    )
    def test_a_route_is_resolved_with_its_trailing_slash(self):
        """Django routes the path with the slash to the step-up view, and
        the path without it to the login callback."""
        without_slash = resolve("/oidc/kc/callback/step-up")
        self.assertEqual(without_slash.url_name, "openid_connect_callback")

        self.assertEqual(check_step_up_configuration(), [])

    @override_settings(ROOT_URLCONF="tests.step_up_route_urls")
    def test_a_trailing_slash_can_make_another_callback(self):
        """Without the slash this path reaches the login callback, and with
        it the step-up view. The URIs are compared as written, and the route
        decides."""
        login = "https://app.example/oidc/kc/callback/step-up"
        cases = ((login, f"{login}/", []), (f"{login}/", login, ["oidc.E003"]))
        for login_uri, step_up_uri, expected in cases:
            servers = _with_step_up(REDIRECT_URI=step_up_uri)
            servers["kc"] = {**servers["kc"], "REDIRECT_URI": login_uri}
            with (
                self.subTest(step_up_uri=step_up_uri),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(
                    [e.id for e in check_step_up_configuration()], expected
                )

    def test_an_unset_grant_ttl_is_accepted(self):
        """None and "" select the default lifetime, as the README says."""
        for ttl in (None, ""):
            with (
                self.subTest(ttl=ttl),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_GRANT_TTL=ttl
                ),
            ):
                self.assertEqual(check_step_up_configuration(), [])

    def test_a_grant_ttl_outside_one_second_to_a_day_is_an_error(self):
        """A longer grant defeats a step-up that asks for a fresh factor."""
        for ttl in (0, -5, "five", " 300", True, float("inf"), 1.5, 10**12):
            with (
                self.subTest(ttl=ttl),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_GRANT_TTL=ttl
                ),
            ):
                self.assertEqual(
                    [e.id for e in check_step_up_configuration()], ["oidc.E003"]
                )

    def test_shapes_that_work_at_runtime_are_accepted(self):
        """A frozenset level list, numeric-string time settings, an explicit
        MAX_AGE of None (sent as 0) and a blank PROMPT (which sends no prompt
        parameter) all work when a step-up runs, so refusing them at startup
        would be wrong."""
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=_with_step_up(
                SATISFIED_BY=frozenset({"gold"}),
                MAX_AUTH_AGE_SECONDS="600",
                MAX_AGE="",
                STATE_TTL_SECONDS="900",
                AUTH_TIME_SKEW_SECONDS="5",
                PROMPT="",
            ),
            STEP_UP_GRANT_TTL="300",
        ):
            self.assertEqual(check_step_up_configuration(), [])
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=_with_step_up(MAX_AGE=None)):
            self.assertEqual(check_step_up_configuration(), [])
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=_with_step_up(
                REQUIRE_AUTH_TIME=False,
                REQUIRE_VERIFIED_EMAIL=False,
                AUTH_TIME_SKEW_SECONDS=0,
            )
        ):
            self.assertEqual(check_step_up_configuration(), [])
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=_with_step_up(
                SUBJECT_CLAIM=None, SUBJECT_FIELD="email"
            )
        ):
            self.assertEqual(check_step_up_configuration(), [])

    def test_a_login_uri_that_cannot_be_parsed_does_not_blame_step_up(self):
        """The login setting is not the step-up one, so it is not reported
        as the step-up REDIRECT_URI."""
        servers = _with_step_up()
        servers["kc"] = {**servers["kc"], "REDIRECT_URI": "https://app:99999/cb"}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(check_step_up_configuration(), [])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(
            REDIRECT_URI="https://app.example/api/oidc/kc/callback"
        )
    )
    def test_a_path_prefix_is_removed_before_the_route_is_found(self):
        """A deployment under ``FORCE_SCRIPT_NAME`` serves the login callback
        there. The prefix is the only one a management command can see."""
        with override_settings(FORCE_SCRIPT_NAME="/api"):
            self.assertEqual(
                [e.id for e in check_step_up_configuration()], ["oidc.E003"]
            )
        with override_settings(FORCE_SCRIPT_NAME=None):
            self.assertEqual(check_step_up_configuration(), [])

    def test_a_cache_that_does_not_wait_for_replies_is_an_error(self):
        """A grant could be spent twice."""
        noreply = {
            "default": {
                "BACKEND": "django.core.cache.backends.memcached.PyMemcacheCache",
                "LOCATION": "127.0.0.1:11211",
                "OPTIONS": {"default_noreply": True},
            }
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS, CACHES=noreply):
            self.assertEqual(
                [e.id for e in check_step_up_configuration()], ["oidc.E003"]
            )
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS={"login-only": {"STEP_UP": {}}},
            CACHES=noreply,
        ):
            self.assertEqual(check_step_up_configuration(), [])

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"login-only": {"STEP_UP": {}}})
    def test_no_step_up_server_is_silent(self):
        """An empty STEP_UP block means step-up is off for that server."""
        self.assertEqual(check_step_up_configuration(), [])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"kc": {**KEYCLOAK, "STEP_UP": True}}
    )
    def test_the_warnings_survive_a_step_up_that_is_not_a_dict(self):
        """System checks run on every manage.py command; one that raises
        takes all of them down."""
        self.assertEqual(check_step_up_demands_fresh_authentication(), [])
        self.assertEqual(check_step_up_accepts_no_auth_time(), [])


class TestSubjectFieldCheck(TestCase):
    """A field that the user model does not have fails every step-up after
    the user proves a factor. An override of ``expected_subject`` can read
    another value, so this is a warning."""

    def test_a_field_the_user_model_does_not_have_is_reported(self):
        """The field is the one the binding resolves, also when only the
        claim is set."""
        for servers in (
            _with_step_up(SUBJECT_FIELD="e_mail"),
            _with_step_up(SUBJECT_CLAIM="upn"),
        ):
            with (
                self.subTest(servers=servers["kc"]["STEP_UP"]),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                ids = [w.id for w in check_step_up_subject_field_exists()]

                self.assertEqual(ids, ["oidc.W005"])

    def test_a_field_of_the_user_model_is_silent(self):
        """A binding that the oidc.E003 check refuses is left to it."""
        for servers in (
            _with_step_up(),
            _with_step_up(SUBJECT_CLAIM=None),
            _with_step_up(SUBJECT_CLAIM="preferred_username"),
            _with_step_up(SUBJECT_FIELD="username"),
            _with_step_up(SUBJECT_CLAIM=["upn"]),
            _with_step_up(SUBJECT_FIELD=["e_mail"]),
        ):
            with (
                self.subTest(servers=servers["kc"]["STEP_UP"]),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_subject_field_exists(), [])


class TestEmailVerificationCheck(TestCase):
    """With the opt-out and the server defaults, nothing checks the address.
    An identity that holds the user's address unverified then passes
    step-up with its own factor."""

    def test_an_opt_out_with_no_server_check_is_reported(self):
        """Both email claims are covered."""
        for claim in ("email", "emails"):
            servers = _with_step_up(SUBJECT_CLAIM=claim, REQUIRE_VERIFIED_EMAIL=False)
            with (
                self.subTest(claim=claim),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                ids = [w.id for w in check_step_up_email_is_verified()]

                self.assertEqual(ids, ["oidc.W006"])

    def test_an_opt_out_with_the_default_binding_is_reported(self):
        """With no SUBJECT_CLAIM, MAP_CLAIM_TO_MODEL sets the claim. The check
        reads the binding, not only the SUBJECT_CLAIM key."""
        block = {
            key: value
            for key, value in KEYCLOAK["STEP_UP"].items()
            if key != "SUBJECT_CLAIM"
        }
        servers = {
            "kc": {**KEYCLOAK, "STEP_UP": {**block, "REQUIRE_VERIFIED_EMAIL": False}}
        }
        for mapping, claim in (({}, "email"), ({"emails": "email"}, "emails")):
            with (
                self.subTest(mapping=mapping),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=servers,
                    OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": mapping},
                ),
            ):
                self.assertNotIn("SUBJECT_CLAIM", servers["kc"]["STEP_UP"])
                self.assertEqual(
                    subject_binding(servers["kc"]["STEP_UP"]), (claim, "email")
                )
                ids = [w.id for w in check_step_up_email_is_verified()]

                self.assertEqual(ids, ["oidc.W006"])

    def test_a_server_check_that_passes_a_missing_claim_is_reported(self):
        """With CHECK_EMAIL_VERIFIED alone, a token with no email_verified
        claim passes. Entra ID and Azure AD B2C omit the claim."""
        for claim in ("email", "emails"):
            opted_out = _with_step_up(SUBJECT_CLAIM=claim, REQUIRE_VERIFIED_EMAIL=False)
            for server in (
                {"CHECK_EMAIL_VERIFIED": True},
                {"CHECK_EMAIL_VERIFIED": "true", "REQUIRE_VERIFIED_EMAIL": False},
            ):
                servers = {"kc": {**opted_out["kc"], **server}}
                with (
                    self.subTest(claim=claim, server=server),
                    override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                ):
                    [warning] = check_step_up_email_is_verified()

                    self.assertEqual(warning.id, "oidc.W006")
                    self.assertIn("set REQUIRE_VERIFIED_EMAIL to True", warning.hint)

    def test_an_emails_binding_is_silent_when_the_server_requires_the_claim(self):
        """Step-up then accepts only a verified email claim that matched. It
        refuses a flag that covers another address, and a token with no
        flag."""
        listed = {"MAP_CLAIM_TO_MODEL": {"emails": "email"}}
        for claim, viewset_config in (("emails", {}), (None, listed)):
            opted_out = _with_step_up(SUBJECT_CLAIM=claim, REQUIRE_VERIFIED_EMAIL=False)
            servers = {"kc": {**opted_out["kc"], "REQUIRE_VERIFIED_EMAIL": True}}
            with (
                self.subTest(claim=claim),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=servers,
                    OPENID_CONNECT_VIEWSET_CONFIG=viewset_config,
                ),
            ):
                self.assertEqual(subject_binding(servers["kc"]["STEP_UP"])[0], "emails")
                self.assertEqual(check_step_up_email_is_verified(), [])

    def test_a_server_value_that_login_refuses_is_silent(self):
        """OpenIDClient raises ImproperlyConfigured for it, so no step-up
        completes on that server."""
        opted_out = _with_step_up(REQUIRE_VERIFIED_EMAIL=False)
        for key in ("CHECK_EMAIL_VERIFIED", "REQUIRE_VERIFIED_EMAIL"):
            servers = {"kc": {**opted_out["kc"], key: "maybe"}}
            with (
                self.subTest(key=key),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_email_is_verified(), [])

    def test_a_check_that_still_applies_is_silent(self):
        """The step-up check, a server that requires the claim, or a binding
        that is not by email."""
        opted_out = _with_step_up(REQUIRE_VERIFIED_EMAIL=False)
        by_default = _with_step_up(SUBJECT_CLAIM=None, REQUIRE_VERIFIED_EMAIL=False)
        for servers in (
            _with_step_up(),
            _with_step_up(REQUIRE_VERIFIED_EMAIL=True),
            {"kc": {**opted_out["kc"], "REQUIRE_VERIFIED_EMAIL": True}},
            {"kc": {**opted_out["kc"], "REQUIRE_VERIFIED_EMAIL": "true"}},
            {"kc": {**by_default["kc"], "REQUIRE_VERIFIED_EMAIL": True}},
            {
                "kc": {
                    **opted_out["kc"],
                    "CHECK_EMAIL_VERIFIED": True,
                    "REQUIRE_VERIFIED_EMAIL": True,
                }
            },
            _with_step_up(
                SUBJECT_CLAIM="preferred_username", REQUIRE_VERIFIED_EMAIL=False
            ),
        ):
            with (
                self.subTest(servers=servers),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_email_is_verified(), [])


class TestUsernameBindingCheck(TestCase):
    """Login can give the user an app username that differs from the
    provider's, and a provider can let users choose theirs. Another provider
    account can then hold the bound value and pass step-up."""

    def test_a_username_binding_is_reported(self):
        """By the claim, or by the user model's USERNAME_FIELD."""
        for overrides in (
            {"SUBJECT_CLAIM": "preferred_username"},
            {"SUBJECT_CLAIM": None, "SUBJECT_FIELD": "username"},
            {"SUBJECT_CLAIM": "nickname", "SUBJECT_FIELD": "username"},
            {"SUBJECT_CLAIM": "preferred_username", "SUBJECT_FIELD": "email"},
        ):
            servers = _with_step_up(**overrides)
            with (
                self.subTest(overrides=overrides),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                [warning] = check_step_up_subject_is_not_a_username()

                self.assertEqual(warning.id, "oidc.W007")
                self.assertIn("such as sub", warning.hint)

    def test_a_provider_assigned_or_email_binding_is_silent(self):
        """sub is assigned by the provider. oidc.W006 covers email."""
        for overrides in (
            {},
            {"SUBJECT_CLAIM": None},
            {"SUBJECT_CLAIM": "emails"},
            {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "username"},
            {"SUBJECT_CLAIM": "upn", "SUBJECT_FIELD": "email"},
            {"SUBJECT_CLAIM": ["preferred_username"]},
        ):
            servers = _with_step_up(**overrides)
            with (
                self.subTest(overrides=overrides),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_subject_is_not_a_username(), [])

    def test_the_user_models_username_field_is_read(self):
        """Not the name "username". Email bindings stay with oidc.W006."""
        model = SimpleNamespace(USERNAME_FIELD="email")
        for overrides, expected in (
            ({"SUBJECT_CLAIM": "upn", "SUBJECT_FIELD": "email"}, ["oidc.W007"]),
            ({"SUBJECT_CLAIM": "nickname", "SUBJECT_FIELD": "username"}, []),
            ({"SUBJECT_CLAIM": "email"}, []),
        ):
            servers = _with_step_up(**overrides)
            with (
                self.subTest(overrides=overrides),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.checks.get_user_model", return_value=model),
            ):
                ids = [w.id for w in check_step_up_subject_is_not_a_username()]

                self.assertEqual(ids, expected)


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


class TestChecksSurviveBadServers(TestCase):
    """A check that raises takes every other check down with it."""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": "not a dict"})
    def test_a_server_that_is_not_a_dict_does_not_crash_the_checks(self):
        """Each check skips the server."""
        self.assertEqual(check_request_mode(None), [])
        self.assertEqual(check_step_up_configuration(), [])
        self.assertEqual(check_step_up_demands_fresh_authentication(), [])
        self.assertEqual(check_step_up_grants_use_a_shared_cache(), [])
        self.assertEqual(check_step_up_subject_field_exists(), [])
        self.assertEqual(check_step_up_email_is_verified(), [])
        self.assertEqual(check_step_up_subject_is_not_a_username(), [])
        self.assertEqual(check_step_up_accepts_no_auth_time(), [])


def _oidc_message_ids():
    """The ids of the oidc messages that all registered checks give"""
    return sorted(m.id for m in run_checks() if (m.id or "").startswith("oidc."))


class TestChecksWithoutStepUp(SimpleTestCase):
    """An upgrade that adds no STEP_UP block must give no new message."""

    def test_the_test_settings_give_no_oidc_message(self):
        """The test settings have auth servers and no STEP_UP block, with
        Django's error reporter and filter, a local-memory cache and no
        STEP_UP_POPUP_ORIGIN. A STEP_UP block makes oidc.W002, oidc.W004 and
        oidc.W008 fire on these settings. Thus the "no step-up" guard of
        each check keeps them silent."""
        servers = settings.OPENID_CONNECT_AUTH_SERVERS
        self.assertTrue(servers)
        self.assertFalse(any("STEP_UP" in server for server in servers.values()))
        for name in ("DEFAULT_EXCEPTION_REPORTER", "DEFAULT_EXCEPTION_REPORTER_FILTER"):
            self.assertEqual(getattr(settings, name), getattr(global_settings, name))
        self.assertFalse(hasattr(settings, "STEP_UP_POPUP_ORIGIN"))
        self.assertEqual(
            settings.CACHES["default"]["BACKEND"],
            "django.core.cache.backends.locmem.LocMemCache",
        )

        self.assertEqual(_oidc_message_ids(), [])

        with override_settings(OPENID_CONNECT_AUTH_SERVERS={**servers, "kc": KEYCLOAK}):
            with_step_up = set(_oidc_message_ids())
        self.assertLessEqual({"oidc.W002", "oidc.W004", "oidc.W008"}, with_step_up)
