"""Tests for module oidc.stepup: assurance and provider answers"""

import time
from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase
from django.test.utils import override_settings

from oidc.client import ID_TOKEN_LEEWAY_SECONDS
from oidc.stepup import (
    AUTH_TIME_LEEWAY_SECONDS,
    _auth_time_not_after_start,
    build_step_up_url,
    redeem_step_up,
    verify_assurance,
)
from tests.stepup_fixtures import KEYCLOAK, SERVERS, _any_session


class TestVerifyAssurance(TestCase):
    """Tests for function verify_assurance"""

    def test_a_matching_level_with_a_fresh_auth_time_satisfies(self):
        """The level and the time both pass."""
        satisfied, _ = verify_assurance(
            {"acr": "gold", "auth_time": time.time()}, KEYCLOAK["STEP_UP"]
        )

        self.assertTrue(satisfied)

    def test_an_absent_claim_never_satisfies(self):
        """The silent downgrade: a valid token for the right user carrying no
        assurance claim at all."""
        satisfied, reason = verify_assurance(
            {"auth_time": time.time()}, KEYCLOAK["STEP_UP"]
        )

        self.assertFalse(satisfied)
        self.assertEqual(reason, "claim_absent")

    def test_a_lower_level_does_not_satisfy(self):
        """A level SATISFIED_BY does not list is refused."""
        satisfied, reason = verify_assurance(
            {"acr": "silver", "auth_time": time.time()}, KEYCLOAK["STEP_UP"]
        )

        self.assertFalse(satisfied)
        self.assertEqual(reason, "claim_unmatched")

    def test_an_age_limit_that_is_not_valid_is_the_default(self):
        """A bad value must not remove the limit, and text that is not a
        number must not raise after the state is burned."""
        for limit in ("6 00", float("inf"), 10**12, True, 0, -1):
            config = {**KEYCLOAK["STEP_UP"], "MAX_AUTH_AGE_SECONDS": limit}
            with self.subTest(limit=limit):
                within = verify_assurance(
                    {"acr": "gold", "auth_time": time.time() - 290}, config
                )
                beyond = verify_assurance(
                    {"acr": "gold", "auth_time": time.time() - 310}, config
                )

                self.assertEqual(within, (True, ""))
                self.assertEqual(beyond, (False, "auth_time_stale"))

    def test_the_configured_age_limit_is_the_one_applied(self):
        """120 rather than the default 300, so a setting that is ignored
        or misspelled fails here. Text of digits works as the int does."""
        for limit in (120, "120"):
            config = {**KEYCLOAK["STEP_UP"], "MAX_AUTH_AGE_SECONDS": limit}
            with self.subTest(limit=limit):
                within = verify_assurance(
                    {"acr": "gold", "auth_time": time.time() - 110}, config
                )
                beyond = verify_assurance(
                    {"acr": "gold", "auth_time": time.time() - 130}, config
                )

                self.assertEqual(within, (True, ""))
                self.assertEqual(beyond, (False, "auth_time_stale"))

    def test_an_auth_time_too_large_for_a_float_is_refused(self):
        """JSON decodes a 400-digit number as an int that float() cannot
        hold."""
        satisfied, reason = verify_assurance(
            {"acr": "gold", "auth_time": 10**400}, KEYCLOAK["STEP_UP"]
        )

        self.assertFalse(satisfied)
        self.assertEqual(reason, "auth_time_invalid")

    def test_a_stale_authentication_does_not_satisfy(self):
        """An auth_time older than MAX_AUTH_AGE_SECONDS is refused."""
        satisfied, reason = verify_assurance(
            {"acr": "gold", "auth_time": time.time() - 4000}, KEYCLOAK["STEP_UP"]
        )

        self.assertFalse(satisfied)
        self.assertEqual(reason, "auth_time_stale")

    def test_an_auth_time_at_the_age_limit_satisfies(self):
        """A sign-in exactly MAX_AUTH_AGE_SECONDS ago is still fresh."""
        config = {**KEYCLOAK["STEP_UP"], "MAX_AUTH_AGE_SECONDS": 300}
        with patch("oidc.stepup.time.time", return_value=10_300.0):
            at_limit = verify_assurance({"acr": "gold", "auth_time": 10_000}, config)
            past_limit = verify_assurance({"acr": "gold", "auth_time": 9_999}, config)
            half_past = verify_assurance({"acr": "gold", "auth_time": 9_999.5}, config)

        self.assertEqual(at_limit, (True, ""))
        self.assertEqual(past_limit, (False, "auth_time_stale"))
        self.assertEqual(half_past, (False, "auth_time_stale"))

    def test_a_sign_in_later_in_the_start_second_is_refused(self):
        """Whole seconds are compared, so a fraction later in the second in
        which the flow started is still that second."""
        self.assertTrue(_auth_time_not_after_start({"auth_time": 1000.7}, 1000.2, 0))
        self.assertFalse(_auth_time_not_after_start({"auth_time": 1001}, 1000.2, 0))

    def test_an_auth_time_in_the_future_does_not_satisfy(self):
        """A time past the clock leeway cannot be a real sign-in."""
        satisfied, reason = verify_assurance(
            {"acr": "gold", "auth_time": time.time() + 600}, KEYCLOAK["STEP_UP"]
        )

        self.assertFalse(satisfied)
        self.assertEqual(reason, "auth_time_stale")

    def test_an_auth_time_within_the_clock_leeway_satisfies(self):
        """A provider clock that runs a little ahead is not a refusal."""
        satisfied, reason = verify_assurance(
            {"acr": "gold", "auth_time": time.time() + AUTH_TIME_LEEWAY_SECONDS / 2},
            KEYCLOAK["STEP_UP"],
        )

        self.assertEqual((satisfied, reason), (True, ""))

    def test_an_auth_time_just_past_the_clock_leeway_does_not_satisfy(self):
        """One second past the leeway is refused, so the leeway is the
        limit and not a larger value."""
        satisfied, reason = verify_assurance(
            {"acr": "gold", "auth_time": time.time() + AUTH_TIME_LEEWAY_SECONDS + 1},
            KEYCLOAK["STEP_UP"],
        )

        self.assertFalse(satisfied)
        self.assertEqual(reason, "auth_time_stale")

    def test_the_clock_leeway_is_the_id_token_leeway(self):
        """The ID token check refuses an ``iat`` past its leeway first, and
        ``auth_time`` is never after ``iat``. A larger leeway here could
        never apply."""
        now = time.time()
        ahead = {
            30: (True, ""),
            45: (False, "auth_time_stale"),
        }
        for seconds, expected in ahead.items():
            with self.subTest(seconds=seconds):
                self.assertEqual(
                    verify_assurance(
                        {"acr": "gold", "auth_time": now + seconds},
                        KEYCLOAK["STEP_UP"],
                    ),
                    expected,
                )
        self.assertEqual(AUTH_TIME_LEEWAY_SECONDS, ID_TOKEN_LEEWAY_SECONDS)

    def test_an_auth_time_that_is_not_a_finite_number_is_invalid(self):
        """auth_time is a JSON number (OpenID Connect Core 2). Text of a
        fresh time is not one. Python treats True as 1, which would give
        auth_time_stale. NaN compares false both ways, so it would pass
        every age check. The opt-out accepts only a token with no
        auth_time, so it refuses these values too, also the falsy ones
        that are not None."""
        now = int(time.time())
        for require in (True, False):
            config = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": require}
            values = (str(now), True, float("nan"), float("inf"), False, "", [], {})
            for value in values:
                with self.subTest(require=require, value=value):
                    satisfied, reason = verify_assurance(
                        {"acr": "gold", "auth_time": value}, config
                    )

                    self.assertFalse(satisfied)
                    self.assertEqual(reason, "auth_time_invalid")

    def test_a_null_auth_time_is_absent(self):
        """JSON null holds no time. The default refuses it as absent, and
        the opt-out accepts it as it accepts a token with no auth_time."""
        claims = {"acr": "gold", "auth_time": None}
        required = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": True}
        off = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": False}

        self.assertEqual(
            verify_assurance(claims, required), (False, "auth_time_absent")
        )
        self.assertEqual(verify_assurance(claims, off), (True, ""))

    def test_an_int_or_a_float_auth_time_is_read(self):
        """The counterpart of the test above: a fresh number passes."""
        for value in (int(time.time()), time.time()):
            with self.subTest(value=type(value).__name__):
                self.assertEqual(
                    verify_assurance(
                        {"acr": "gold", "auth_time": value}, KEYCLOAK["STEP_UP"]
                    ),
                    (True, ""),
                )

    def test_only_false_turns_off_the_auth_time_check(self):
        """A null setting must not drop the freshness proof."""
        unset = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": None}
        off = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": False}

        self.assertEqual(
            verify_assurance({"acr": "gold"}, unset), (False, "auth_time_absent")
        )
        self.assertEqual(verify_assurance({"acr": "gold"}, off), (True, ""))

    def test_the_opt_out_still_bounds_an_auth_time_that_is_present(self):
        """REQUIRE_AUTH_TIME False lets only a token with no auth_time pass.
        A valid auth_time gets both bounds of the age check."""
        off = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": False}
        now = time.time()
        too_old = now - off["MAX_AUTH_AGE_SECONDS"] - 10
        too_new = now + AUTH_TIME_LEEWAY_SECONDS + 10
        self.assertEqual(
            verify_assurance({"acr": "gold", "auth_time": now}, off), (True, "")
        )
        for auth_time in (too_old, too_new):
            with self.subTest(auth_time=auth_time - now):
                self.assertEqual(
                    verify_assurance({"acr": "gold", "auth_time": auth_time}, off),
                    (False, "auth_time_stale"),
                )

    def test_an_unset_require_auth_time_requires_auth_time(self):
        """With no REQUIRE_AUTH_TIME key, the default requires auth_time."""
        config = {"CLAIM": "acr", "SATISFIED_BY": ["gold"]}

        self.assertEqual(
            verify_assurance({"acr": "gold"}, config), (False, "auth_time_absent")
        )
        self.assertEqual(
            verify_assurance({"acr": "gold", "auth_time": time.time()}, config),
            (True, ""),
        )

    def test_a_missing_auth_time_does_not_satisfy(self):
        """Without auth_time the factor cannot be shown to be fresh."""
        satisfied, reason = verify_assurance({"acr": "gold"}, KEYCLOAK["STEP_UP"])

        self.assertFalse(satisfied)
        self.assertEqual(reason, "auth_time_absent")

    def test_wso2_answers_with_amr_as_authenticator_names(self):
        """Not RFC 8176 values, which is why the claim is configuration
        rather than a constant. ``stepped_up`` is the value that WSO2
        Identity Server 7.3.0 sent after a TOTP sign-in."""
        config = {
            "CLAIM": "amr",
            "SATISFIED_BY": ["totp"],
            "REQUIRE_AUTH_TIME": False,
        }

        stepped_up = {"amr": ["BasicAuthenticator", "totp"]}
        password_only = {"amr": ["BasicAuthenticator"]}

        self.assertTrue(verify_assurance(stepped_up, config)[0])
        self.assertFalse(verify_assurance(password_only, config)[0])

    def test_azure_b2c_answers_with_tfp_as_a_user_flow_name(self):
        """Only the user flow that asks for MFA satisfies."""
        config = {
            "CLAIM": "tfp",
            "SATISFIED_BY": ["B2C_1_MFA"],
            "REQUIRE_AUTH_TIME": False,
        }

        self.assertTrue(verify_assurance({"tfp": "B2C_1_MFA"}, config)[0])
        self.assertFalse(verify_assurance({"tfp": "B2C_1_SignUpSignIn"}, config)[0])

    def test_an_unconfigured_claim_never_satisfies(self):
        """Otherwise a deployment that forgot to configure one would treat
        every token as proof."""
        satisfied, reason = verify_assurance({"acr": "gold"}, {})

        self.assertFalse(satisfied)
        self.assertEqual(reason, "claim_unconfigured")

    def test_the_log_names_the_setting_that_is_unconfigured(self):
        """A CLAIM of None, or a SATISFIED_BY that is not a list of levels,
        refuses. The one log line names the bad setting only."""
        claims = {"acr": "gold", "auth_time": time.time()}
        for config, named, other in (
            ({"CLAIM": None, "SATISFIED_BY": ["gold"]}, "CLAIM", "SATISFIED_BY"),
            ({"CLAIM": "acr", "SATISFIED_BY": "gold"}, "SATISFIED_BY", "CLAIM"),
        ):
            with (
                self.subTest(named=named),
                self.assertLogs("oidc.stepup", "WARNING") as logs,
            ):
                result = verify_assurance(claims, config)

                self.assertEqual(result, (False, "claim_unconfigured"))
                self.assertEqual(len(logs.output), 1, logs.output)
                self.assertIn(f"STEP_UP['{named}']", logs.output[0])
                self.assertNotIn(other, logs.output[0])

    def test_a_missing_claim_logs_the_names_the_token_carried(self):
        """The log lists the claim names, so the settings can follow the
        provider. It never logs a claim value."""
        cases = (
            ({"amr": ["totp"], "email": "a@example.com"}, "claim_absent"),
            (
                {"acr": "gold", "amr": ["totp"], "email": "a@example.com"},
                "auth_time_absent",
            ),
        )
        for claims, expected in cases:
            with (
                self.subTest(expected=expected),
                self.assertLogs("oidc.stepup", "WARNING") as logs,
            ):
                result = verify_assurance(claims, KEYCLOAK["STEP_UP"])

                self.assertEqual(result, (False, expected))
                names = ", ".join(sorted(claims))
                self.assertIn(f"claims: {names}", logs.output[-1])
                self.assertNotIn("a@example.com", "".join(logs.output))
                self.assertNotIn("totp", "".join(logs.output))

    def test_a_claim_that_does_not_match_is_logged_without_its_value(self):
        """CLAIM can name any claim, so its value can be personal data."""
        config = {**KEYCLOAK["STEP_UP"], "CLAIM": "email"}
        claims = {"email": "a@example.com", "auth_time": time.time()}
        with self.assertLogs("oidc.stepup", "WARNING") as logs:
            result = verify_assurance(claims, config)

        self.assertEqual(result, (False, "claim_unmatched"))
        self.assertIn("'email'", logs.output[-1])
        self.assertNotIn("a@example.com", "".join(logs.output))

    def test_a_claim_name_with_a_line_break_stays_on_one_log_line(self):
        """The provider chooses the names, so a name cannot add a log line."""
        claims = {"acr": "gold", "x\nWARNING forged": 1}
        with self.assertLogs("oidc.stepup", "WARNING") as logs:
            verify_assurance(claims, KEYCLOAK["STEP_UP"])

        self.assertNotIn("\n", logs.output[-1])
        self.assertIn("claims: acr, x\\nWARNING forged", logs.output[-1])


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestProviderMisbehaviour(TestCase):
    """Providers that answer in unexpected shapes. A shape that crashes
    reaches the user as a traceback, and one that matches by accident passes
    a step-up that should fail.
    """

    def setUp(self):
        cache.clear()

    def test_an_exchange_failure_is_a_refusal_not_a_traceback(self):
        """A provider that is down, a rejected code, or a nonce that does not
        verify are all refusals from the caller's point of view."""
        _, state = build_step_up_url("kc")

        with (
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
                side_effect=RuntimeError("upstream is down"),
            ),
            self.assertLogs("oidc.stepup", "ERROR") as logs,
        ):
            claims, _, reason = redeem_step_up(
                "kc", "code", state, check_context=_any_session
            )

        self.assertIsNone(claims)
        self.assertEqual(reason, "exchange_failed")
        # No traceback and no message: the failing frame holds the provider's
        # tokens and the PKCE verifier, and the message can echo them.
        self.assertEqual([r.exc_info for r in logs.records], [None])
        self.assertIn("RuntimeError", logs.output[0])
        self.assertIn("'kc'", logs.output[0])
        self.assertNotIn("upstream is down", logs.output[0])

    def test_a_string_claim_is_not_split_into_characters(self):
        """set("gold") is {"g","o","l","d"}, which can intersect a
        single-character accepted value by accident."""
        config = {
            "CLAIM": "amr",
            "SATISFIED_BY": ["g"],
            "REQUIRE_AUTH_TIME": False,
        }

        self.assertFalse(verify_assurance({"amr": "gold"}, config)[0])

    def test_a_numeric_level_matches_the_text_the_provider_sends(self):
        """acr_values carries the level as text and OIDC Core defines acr as
        a string, so a level configured as 2 comes back as "2"."""
        config = {"CLAIM": "acr", "SATISFIED_BY": [2], "REQUIRE_AUTH_TIME": False}

        self.assertTrue(verify_assurance({"acr": "2"}, config)[0])

    def test_a_textual_level_matches_a_numeric_claim(self):
        """A level configured as text matches a claim sent as an int."""
        config = {"CLAIM": "loa", "SATISFIED_BY": ["2"], "REQUIRE_AUTH_TIME": False}

        self.assertTrue(verify_assurance({"loa": 2}, config)[0])

    def test_a_boolean_claim_is_not_a_level(self):
        """Python treats True as 1, and str(True) is "True": neither may let a
        boolean satisfy a level."""
        config = {
            "CLAIM": "loa",
            "SATISFIED_BY": [1, "True"],
            "REQUIRE_AUTH_TIME": False,
        }

        self.assertEqual(
            verify_assurance({"loa": True}, config), (False, "claim_unmatched")
        )

    def test_a_blank_level_is_not_a_level(self):
        """A token with a blank claim would otherwise prove a blank level."""
        for blank in ("", " "):
            config = {
                "CLAIM": "acr",
                "SATISFIED_BY": [blank],
                "REQUIRE_AUTH_TIME": False,
            }
            with self.subTest(blank=blank):
                self.assertEqual(
                    verify_assurance({"acr": blank}, config),
                    (False, "claim_unconfigured"),
                )

    def test_a_list_with_an_invalid_level_is_refused_whole(self):
        """The request and the callback read the same list. Part of it cannot
        be accepted while the rest is ignored."""
        for invalid in (None, True, 2.0, "", "gold silver"):
            config = {
                "CLAIM": "acr",
                "SATISFIED_BY": ["gold", invalid],
                "REQUIRE_AUTH_TIME": False,
            }
            with self.subTest(invalid=invalid):
                self.assertEqual(
                    verify_assurance({"acr": "gold"}, config),
                    (False, "claim_unconfigured"),
                )

    def test_a_string_satisfied_by_is_refused_not_split(self):
        """As a string, "10" would accept a level-1 token."""
        config = {"CLAIM": "acr", "SATISFIED_BY": "10", "REQUIRE_AUTH_TIME": False}

        self.assertEqual(
            verify_assurance({"acr": "1"}, config), (False, "claim_unconfigured")
        )

    def test_a_one_shot_satisfied_by_is_refused_not_consumed(self):
        """A generator gives its levels once. The first read would empty it
        and leave nothing for the next request."""
        config = {
            "CLAIM": "acr",
            "SATISFIED_BY": (level for level in ["gold"]),
            "REQUIRE_AUTH_TIME": False,
        }

        self.assertEqual(
            verify_assurance({"acr": "gold"}, config), (False, "claim_unconfigured")
        )
        self.assertEqual(list(config["SATISFIED_BY"]), ["gold"])

    def test_each_reusable_satisfied_by_is_accepted(self):
        """Each collection type works when read more than once."""
        for levels in (["gold"], ("gold",), {"gold"}, frozenset({"gold"})):
            with self.subTest(levels=levels):
                config = {
                    "CLAIM": "acr",
                    "SATISFIED_BY": levels,
                    "REQUIRE_AUTH_TIME": False,
                }
                self.assertEqual(verify_assurance({"acr": "gold"}, config), (True, ""))

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "broken": {
                k: v for k, v in KEYCLOAK.items() if k != "AUTHORIZATION_ENDPOINT"
            }
        }
    )
    def test_a_server_with_no_authorization_endpoint_fails_loudly(self):
        """Otherwise the browser is sent to "None?client_id=...". The server
        has a STEP_UP block, so only the endpoint check can refuse it."""
        with self.assertRaisesMessage(ValueError, "AUTHORIZATION_ENDPOINT"):
            build_step_up_url("broken")
