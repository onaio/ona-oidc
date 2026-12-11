"""Tests for module oidc.stepup: auth_time and nonce checks on redeem"""

import math
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from django.core.cache import cache
from django.core.cache.backends.base import InvalidCacheKey
from django.test import TestCase
from django.test.utils import override_settings

from oidc.client import NonceVerificationFailed, OpenIDClient
from oidc.stepup import (
    _step_up_state_key,
    build_step_up_url,
    redeem_step_up,
    step_up_config,
    step_up_state_auth_server,
    verify_assurance,
)
from tests.error_reports import escaped_frames, reported_locals
from tests.stepup_fixtures import (
    KEYCLOAK,
    SERVERS,
    ClearsCache,
    _any_session,
    _redeem_with,
    _start_flow_at,
    flow_nonce,
    provider_returns,
)


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestRedeemStepUpAuthTimeAndNonce(ClearsCache, TestCase):
    """Tests for function redeem_step_up: auth_time and nonce checks"""

    def test_an_authentication_from_before_the_flow_began_is_refused(self):
        """A provider that ignores max_age=0 answers from the session and
        returns the login's auth_time. Recent enough for MAX_AUTH_AGE_SECONDS,
        but not a factor proved for this request."""
        _, state = build_step_up_url("kc")

        claims, _, reason = _redeem_with(
            {"acr": "gold", "auth_time": time.time() - 120}, "kc", state
        )

        self.assertIsNone(claims)
        self.assertEqual(reason, "auth_time_stale")

    def test_an_auth_time_in_the_second_the_flow_began_is_refused(self):
        """Keycloak 26 and WSO2 IS 7.3 measure max_age in whole seconds. In
        the second that the flow starts, they reuse the session of the last
        login with no prompt, and send its auth_time. A person cannot sign
        in with a password and a code in the same second. The next second
        passes."""
        started_at = 1_796_619_451.198
        same_second = _redeem_with(
            {"acr": "gold", "auth_time": math.floor(started_at)},
            "kc",
            _start_flow_at(started_at),
        )
        next_second = _redeem_with(
            {"acr": "gold", "auth_time": math.floor(started_at) + 1},
            "kc",
            _start_flow_at(started_at),
        )

        later_in_same_second = _redeem_with(
            {"acr": "gold", "auth_time": math.floor(started_at) + 0.1},
            "kc",
            _start_flow_at(started_at),
        )

        self.assertIsNone(same_second[0])
        self.assertEqual(same_second[2], "auth_time_stale")
        self.assertIsNone(later_in_same_second[0])
        self.assertEqual(later_in_same_second[2], "auth_time_stale")
        self.assertIsNone(next_second[2])
        self.assertEqual(next_second[0]["acr"], "gold")

    def test_an_auth_time_one_second_before_the_flow_is_refused(self):
        """A provider that ignores max_age=0 can return a session from a few
        seconds earlier."""
        started_at = 1_000_000.75
        state = _start_flow_at(started_at)

        claims, _, reason = _redeem_with(
            {"acr": "gold", "auth_time": math.floor(started_at) - 1}, "kc", state
        )

        self.assertIsNone(claims)
        self.assertEqual(reason, "auth_time_stale")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "STEP_UP": {**KEYCLOAK["STEP_UP"], "AUTH_TIME_SKEW_SECONDS": 30},
            }
        }
    )
    def test_a_configured_skew_is_the_only_allowance(self):
        """auth_time must be after the second in which the flow started,
        less the skew."""
        started_at = 1_000_000.75
        edge = math.floor(started_at) - 30
        within = _redeem_with(
            {"acr": "gold", "auth_time": edge + 1}, "kc", _start_flow_at(started_at)
        )
        beyond = _redeem_with(
            {"acr": "gold", "auth_time": edge}, "kc", _start_flow_at(started_at)
        )

        self.assertIsNone(within[2])
        self.assertEqual(beyond[2], "auth_time_stale")

    def test_a_skew_as_long_as_the_age_limit_is_no_allowance(self):
        """Otherwise a session from before the flow passes both checks. The
        builder refuses this setting, so the flow starts before the setting
        changes, and the callback reads the setting again."""
        started_at = 1_000_000.75
        state = _start_flow_at(started_at)
        servers = {
            "kc": {
                **KEYCLOAK,
                "STEP_UP": {
                    **KEYCLOAK["STEP_UP"],
                    "AUTH_TIME_SKEW_SECONDS": 300,
                    "MAX_AUTH_AGE_SECONDS": 300,
                },
            }
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            _, _, reason = _redeem_with(
                {"acr": "gold", "auth_time": math.floor(started_at) - 1},
                "kc",
                state,
            )

        self.assertEqual(reason, "auth_time_stale")

    def test_a_skew_that_is_not_valid_after_the_flow_started_is_no_allowance(self):
        """The builder refuses a bad skew, so the flow starts before the
        setting changes, and the callback reads the setting again. The
        callback then uses a skew of 0: the second after the start passes,
        and the start second is stale."""
        started_at = 1_000_000.75
        for skew in ("5s", -1, True):
            same = _start_flow_at(started_at)
            after = _start_flow_at(started_at)
            block = {**KEYCLOAK["STEP_UP"], "AUTH_TIME_SKEW_SECONDS": skew}
            with (
                self.subTest(skew=skew),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS={"kc": {**KEYCLOAK, "STEP_UP": block}}
                ),
            ):
                floor = math.floor(started_at)
                refused = _redeem_with({"acr": "gold", "auth_time": floor}, "kc", same)
                passed = _redeem_with(
                    {"acr": "gold", "auth_time": floor + 1}, "kc", after
                )

                self.assertEqual(refused[2], "auth_time_stale")
                self.assertIsNone(passed[2])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "STEP_UP": {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": False},
            }
        }
    )
    def test_the_opt_out_still_refuses_an_auth_time_before_the_flow(self):
        """REQUIRE_AUTH_TIME False removes only the age check. The README
        says a numeric auth_time must still not be before the flow started,
        and verify_assurance accepts these claims, so only redeem refuses."""
        config = step_up_config("kc")
        self.assertIs(config["REQUIRE_AUTH_TIME"], False)
        started_at = time.time() - 10
        claims = {"acr": "gold", "auth_time": math.floor(started_at) - 1}
        self.assertEqual(verify_assurance(claims, config), (True, ""))

        redeemed, _, reason = _redeem_with(claims, "kc", _start_flow_at(started_at))

        self.assertIsNone(redeemed)
        self.assertEqual(reason, "auth_time_stale")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "STEP_UP": {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": False},
            }
        }
    )
    def test_the_opt_out_accepts_a_token_with_no_auth_time(self):
        """The opt-out exists for a provider that sends no auth_time. A
        missing auth_time does not count as a time before the flow."""
        config = step_up_config("kc")
        self.assertIs(config["REQUIRE_AUTH_TIME"], False)
        _, state = build_step_up_url("kc")

        claims, _, reason = _redeem_with({"acr": "gold"}, "kc", state)

        self.assertIsNone(reason)
        self.assertNotIn("auth_time", claims)
        self.assertEqual(verify_assurance(claims, config), (True, ""))

    def test_an_auth_time_that_is_not_a_number_is_refused_with_either_setting(self):
        """Text of a time from before the flow, or True, is not a JSON
        number. The opt-out is for a provider that sends no auth_time, so
        it must not accept a value that is present but not a number, also
        a falsy one such as False or "". The positive half is a numeric
        auth_time in the flow, which passes."""
        started_at = time.time() - 10
        before = math.floor(started_at) - 1
        for require in (True, False):
            block = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": require}
            servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}
            with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
                self.assertIs(step_up_config("kc")["REQUIRE_AUTH_TIME"], require)
                fresh = _redeem_with(
                    {"acr": "gold", "auth_time": math.floor(started_at) + 1},
                    "kc",
                    _start_flow_at(started_at),
                )
                self.assertIsNone(fresh[2])
                for value in (str(before), True, False, "", [], {}):
                    with self.subTest(require=require, value=value):
                        claims, _, reason = _redeem_with(
                            {"acr": "gold", "auth_time": value},
                            "kc",
                            _start_flow_at(started_at),
                        )

                        self.assertIsNone(claims)
                        self.assertEqual(reason, "auth_time_invalid")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "STEP_UP": {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": False},
            }
        }
    )
    def test_the_opt_out_accepts_a_null_auth_time_as_absent(self):
        """JSON null holds no time, so it is absent and not invalid."""
        _, state = build_step_up_url("kc")

        claims, _, reason = _redeem_with(
            {"acr": "gold", "auth_time": None}, "kc", state
        )

        self.assertIsNone(reason)
        self.assertIsNone(claims["auth_time"])

    def test_an_authentication_during_the_flow_is_accepted(self):
        """An auth_time after the second in which the flow started is
        fresh."""
        state = _start_flow_at(time.time() - 10)

        claims, _, reason = _redeem_with(
            {"acr": "gold", "auth_time": time.time()}, "kc", state
        )

        self.assertIsNone(reason)
        self.assertEqual(claims["acr"], "gold")

    def test_the_nonce_this_flow_sent_is_accepted(self):
        """A token that echoes this flow's nonce is accepted."""
        url, state = build_step_up_url("kc")
        sent = parse_qs(urlparse(url).query)["nonce"][0]

        claims, _, reason = _redeem_with(
            {"acr": "gold", "nonce": sent}, "kc", state, echo_nonce=False
        )

        self.assertIsNone(reason)
        self.assertEqual(claims["acr"], "gold")

    def test_a_nonce_from_another_flow_is_refused(self):
        """A token minted for another flow must not pass as this one."""
        _, state = build_step_up_url("kc")
        other_url, _ = build_step_up_url("kc")
        other = parse_qs(urlparse(other_url).query)["nonce"][0]

        claims, _, reason = _redeem_with(
            {"acr": "gold", "nonce": other}, "kc", state, echo_nonce=False
        )

        self.assertIsNone(claims)
        self.assertEqual(reason, "nonce_mismatch")

    def test_a_token_without_a_nonce_is_refused(self):
        """A token with no nonce cannot be tied to this flow."""
        _, state = build_step_up_url("kc")
        self.assertTrue(flow_nonce(state))

        claims, _, reason = _redeem_with({"acr": "gold"}, "kc", state, echo_nonce=False)

        self.assertIsNone(claims)
        self.assertEqual(reason, "nonce_mismatch")

    def test_a_state_stored_without_a_nonce_is_refused(self):
        """States started before nonces were stored must be refused, not
        raise. The reason is the one for any state of the wrong shape."""
        _, state = build_step_up_url("kc")
        key = _step_up_state_key(state)
        entry = {k: v for k, v in cache.get(key).items() if k != "nonce"}
        cache.set(key, entry, 300)

        claims, _, reason = _redeem_with(
            {"acr": "gold", "nonce": "anything"}, "kc", state, echo_nonce=False
        )

        self.assertIsNone(claims)
        self.assertEqual(reason, "state_unknown")

    def test_a_login_cannot_spend_an_open_step_up_nonce(self):
        """The login callback checks its nonce apart from its state, so a
        step-up nonce in the login nonce cache would pass that check."""
        client = OpenIDClient("kc")
        self.assertTrue(client.cache_nonces)
        _, state = build_step_up_url("kc")

        with (
            provider_returns({"sub": "1", "nonce": flow_nonce(state)}),
            self.assertRaises(NonceVerificationFailed),
        ):
            client.verify_and_decode_id_token("h.p.s")

        _, _, reason = _redeem_with({"acr": "gold"}, "kc", state)
        self.assertIsNone(reason)

    def test_a_login_cannot_spend_an_open_step_up_state(self):
        """The login callback looks its nonce up as a cache key. A nonce that
        names a step-up state key must not pass that check, or it spends the
        step-up."""
        client = OpenIDClient("kc")
        self.assertTrue(client.cache_nonces)
        _, state = build_step_up_url("kc")
        key = _step_up_state_key(state)
        self.assertIsNotNone(cache.get(key))

        with (
            provider_returns({"sub": "1", "nonce": key}),
            self.assertRaises(NonceVerificationFailed),
        ):
            client.verify_and_decode_id_token("h.p.s")

        _, _, reason = _redeem_with({"acr": "gold"}, "kc", state)
        self.assertIsNone(reason)

    def test_a_step_up_state_record_does_not_pass_as_a_login_nonce(self):
        """The record shape is a second guard, for a step-up record under a
        key that has the login nonce shape."""
        client = OpenIDClient("kc")
        _, state = build_step_up_url("kc")
        record = cache.get(_step_up_state_key(state))
        nonce_shaped = "n" * 43
        cache.set(nonce_shaped, record, 300)

        with (
            provider_returns({"sub": "1", "nonce": nonce_shaped}),
            self.assertRaises(NonceVerificationFailed),
        ):
            client.verify_and_decode_id_token("h.p.s")

        self.assertEqual(cache.get(nonce_shaped), record)

    def test_a_login_nonce_cannot_be_redeemed_as_a_step_up_state(self):
        """A login's nonce entry is not a step-up state, and its login can
        still use it."""
        login_url = OpenIDClient("kc").login().url
        login_nonce = parse_qs(urlparse(login_url).query)["nonce"][0]
        login_entry = cache.get(login_nonce)
        self.assertEqual(login_entry["auth_server"], "kc")

        claims, _, reason = _redeem_with(
            {"acr": "gold", "nonce": login_nonce}, "kc", login_nonce, echo_nonce=False
        )

        self.assertIsNone(claims)
        self.assertEqual(reason, "state_unknown")
        self.assertEqual(cache.get(login_nonce), login_entry)

    def test_a_step_up_leaves_an_open_login_nonce_alone(self):
        """Otherwise a step-up callback could spend the nonce of a login in
        progress, and that login would then fail."""
        login_url = OpenIDClient("kc").login().url
        login_nonce = parse_qs(urlparse(login_url).query)["nonce"][0]
        login_entry = cache.get(login_nonce)
        self.assertEqual(login_entry["auth_server"], "kc")
        _, state = build_step_up_url("kc")

        claims, _, reason = _redeem_with(
            {"acr": "gold", "nonce": login_nonce}, "kc", state, echo_nonce=False
        )

        self.assertIsNone(claims)
        self.assertEqual(reason, "nonce_mismatch")
        self.assertEqual(cache.get(login_nonce), login_entry)

    @override_settings(
        CACHES={"default": {"BACKEND": "tests.caches.MemcachedKeyRulesCache"}}
    )
    def test_a_malformed_state_is_unknown_not_a_server_error(self):
        """Memcached raises for a key with spaces or control characters, or
        one over 250 characters. The callback passes the state on as sent.
        Such a state is unknown, not a cache that cannot be read, so the
        lookup does not give the ``unreadable`` value."""
        unreadable = object()
        with self.assertRaises(InvalidCacheKey):
            cache.get(_step_up_state_key("a b"))
        _, good = build_step_up_url("kc")
        self.assertEqual(step_up_state_auth_server(good), "kc")

        for state in ("a b", "x" * 300, "\x00" * 43, "", None):
            with self.subTest(state=state):
                self.assertIsNone(
                    step_up_state_auth_server(state, unreadable=unreadable)
                )
                self.assertEqual(
                    redeem_step_up("kc", "code", state, check_context=_any_session),
                    (None, {}, "state_unknown"),
                )

        self.assertIsNone(_redeem_with({"acr": "gold"}, "kc", good)[2])

    def test_an_error_report_from_the_state_lookup_hides_the_state(self):
        """The state is live while the callback looks up its auth server, so
        an error that escapes the lookup must not show it."""
        _, state = build_step_up_url("kc")
        with patch("oidc.stepup._read_state", side_effect=RuntimeError):
            frames = escaped_frames(
                lambda: step_up_state_auth_server(state),
                RuntimeError,
                "step_up_state_auth_server",
            )

        self.assertEqual(frames[0].f_locals["state"], state)
        self.assertIn("state", reported_locals(frames[0]))
        for frame in frames:
            self.assertNotIn(state, str(reported_locals(frame)))

    def test_a_login_state_cannot_be_redeemed_as_a_step_up(self):
        """The two flows keep separate namespaces; sharing one would let a
        login authorisation be spent as proof of a second factor."""
        from oidc.client import state_cache_key

        _, started = build_step_up_url("kc")
        record = cache.get(_step_up_state_key(started))
        self.assertEqual(record["step_up_auth_server"], "kc")
        shared = "s" * 43
        # A complete step-up record under the login key and under the bare
        # state. Only a step-up key that differs from both refuses it.
        cache.set(state_cache_key(shared), record, 300)
        cache.set(shared, record, 300)

        claims, _, reason = _redeem_with(
            {"acr": "gold", "nonce": record["nonce"]}, "kc", shared, echo_nonce=False
        )

        self.assertIsNone(claims)
        self.assertEqual(reason, "state_unknown")
        self.assertEqual(cache.get(state_cache_key(shared)), record)
        self.assertEqual(cache.get(shared), record)
