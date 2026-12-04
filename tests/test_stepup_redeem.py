"""Tests for module oidc.stepup: redeem the step-up callback"""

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
    STEP_UP_STATE_TTL,
    _step_up_state_key,
    build_step_up_url,
    redeem_step_up,
    step_up_config,
    step_up_state_auth_server,
    verify_assurance,
)
from tests.caches import needs_test_redis, use_test_redis
from tests.error_reports import escaped_frames, reported_locals
from tests.stepup_fixtures import (
    KEYCLOAK,
    SERVERS,
    _any_session,
    _redeem_with,
    _start_flow_at,
    flow_nonce,
    provider_returns,
)


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestRedeemStepUp(TestCase):
    """Tests for function redeem_step_up"""

    def setUp(self):
        cache.clear()

    def _exchange_sends(self, state):
        """The ``redirect_uri`` the code exchange for ``state`` sends."""
        with (
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
                return_value={"id_token": "t"},
            ) as exchange,
            patch(
                "oidc.stepup.OpenIDClient.verify_and_decode_id_token",
                return_value={"nonce": flow_nonce(state)},
            ),
        ):
            redeem_step_up("kc", "code", state, check_context=_any_session)
        return exchange.call_args.kwargs["redirect_uri"]

    def test_the_exchange_sends_the_uri_the_flow_started_with(self):
        """RFC 6749 4.1.3: a URI changed by a rollout while the user is at
        the provider would make the provider refuse the exchange."""
        started_with = KEYCLOAK["STEP_UP"]["REDIRECT_URI"]
        _, state = build_step_up_url("kc")
        moved = {
            **SERVERS,
            "kc": {
                **KEYCLOAK,
                "STEP_UP": {
                    **KEYCLOAK["STEP_UP"],
                    "REDIRECT_URI": "https://app.example/new/callback",
                },
            },
        }

        with override_settings(OPENID_CONNECT_AUTH_SERVERS=moved):
            self.assertEqual(self._exchange_sends(state), started_with)

    def test_a_state_without_a_stored_uri_is_refused(self):
        """Every state stores the URI the builder checked. The setting may
        have changed since, and it was not checked."""
        for stored_uri in ({}, {"redirect_uri": None}, {"redirect_uri": ""}):
            _, state = build_step_up_url("kc")
            key = _step_up_state_key(state)
            kept = {k: v for k, v in cache.get(key).items() if k != "redirect_uri"}
            cache.set(key, {**kept, **stored_uri}, 300)
            with (
                self.subTest(stored_uri=stored_uri),
                patch(
                    "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
                ) as exchange,
            ):
                claims, _, reason = redeem_step_up(
                    "kc", "code", state, check_context=_any_session
                )

                self.assertEqual((claims, reason), (None, "state_unknown"))
                exchange.assert_not_called()

    def test_an_error_report_from_a_direct_caller_hides_the_flow_secrets(self):
        """An app's own callback calls this without the mixin. A context
        check that raises would otherwise show the code, the state and the
        PKCE verifier in the report."""
        _, state = build_step_up_url("kc")
        verifier = cache.get(_step_up_state_key(state))["code_verifier"]

        def failing_check(context):
            raise RuntimeError("application failure")

        frames = escaped_frames(
            lambda: redeem_step_up("kc", "code-1", state, check_context=failing_check),
            RuntimeError,
            "redeem_step_up",
        )

        self.assertEqual(frames[0].f_locals.get("state"), state)
        reported = str(reported_locals(frames[0]))
        for value in (state, "code-1", verifier):
            self.assertNotIn(value, reported)

    def test_a_callback_without_a_code_spends_the_state_and_sends_nothing(self):
        """A provider that refuses, or a user who cancels, returns ``error``
        and no code. No token request goes out."""
        for code in (None, ""):
            with self.subTest(code=code):
                _, fresh = build_step_up_url("kc")
                self.assertIsNotNone(cache.get(_step_up_state_key(fresh)))
                with patch(
                    "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
                ) as exchange:
                    claims, _, reason = redeem_step_up(
                        "kc", code, fresh, check_context=_any_session
                    )

                exchange.assert_not_called()
                self.assertIsNone(claims)
                self.assertEqual(reason, "code_absent")
                self.assertIsNone(cache.get(_step_up_state_key(fresh)))

    def test_a_refused_context_keeps_the_state_and_skips_the_exchange(self):
        """A callback from another session must not use up the flow of the
        session that started it."""
        _, state = build_step_up_url("kc", context={"user": 1})
        with patch.object(OpenIDClient, "retrieve_tokens_using_auth_code") as exchange:
            claims, context, reason = redeem_step_up(
                "kc", "code", state, check_context=lambda context: "state_unbound"
            )

        self.assertEqual((claims, reason), (None, "state_unbound"))
        exchange.assert_not_called()
        self.assertIsNone(_redeem_with({"acr": "gold"}, "kc", state)[2])

    def test_a_refused_context_is_not_handed_back(self):
        """The context holds the session binding. A caller that the context
        check refuses gets none of it, as for a callback to the wrong
        server."""
        stored = {"user": 1, "binding": "b"}
        _, state = build_step_up_url("kc", context=stored)
        seen = []

        def refuse(context):
            seen.append(context)
            return "state_unbound"

        claims, context, reason = redeem_step_up(
            "kc", "code", state, check_context=refuse
        )

        self.assertEqual(seen, [stored])
        self.assertEqual((claims, context, reason), (None, {}, "state_unbound"))

    def test_only_none_accepts_the_context(self):
        """A hook that returns a failed comparison, such as ``False``, must
        not let the callback go on to the exchange."""
        for refusal in (False, "", 0, [], {}):
            with self.subTest(refusal=refusal):
                _, state = build_step_up_url("kc", context={"user": 1})
                with patch.object(
                    OpenIDClient, "retrieve_tokens_using_auth_code"
                ) as exchange:
                    claims, _context, reason = redeem_step_up(
                        "kc", "code", state, check_context=lambda c, r=refusal: r
                    )

                self.assertEqual((claims, reason), (None, "state_unbound"))
                exchange.assert_not_called()
                self.assertIsNotNone(cache.get(_step_up_state_key(state)))

    def test_an_unreachable_cache_names_no_auth_server(self):
        """A cache error is read as an unknown state, not raised. The log
        gives only the error type, because the message holds the key, and
        the key holds the state."""
        _, state = build_step_up_url("kc")
        error = ConnectionError(f"lost the connection to {_step_up_state_key(state)}")
        with (
            patch("oidc.stepup.cache.get", side_effect=error),
            self.assertLogs("oidc.stepup", "ERROR") as logs,
        ):
            self.assertIsNone(step_up_state_auth_server(state))

        self.assertEqual(
            logs.output,
            ["ERROR:oidc.stepup:step-up: could not read the state (ConnectionError)"],
        )
        self.assertEqual([record.exc_info for record in logs.records], [None])

    def test_an_unreachable_cache_is_a_storage_failure(self):
        """A refusal the callback reports, not a 500. It is not reported as an
        unknown or spent state, because the state can still be valid. The
        log gives neither the error message nor a traceback, because both
        hold the key, and the key holds the state."""
        _, state = build_step_up_url("kc")
        error = ConnectionError(f"lost the connection to {_step_up_state_key(state)}")
        for method, verb in (("get", "read"), ("delete", "delete")):
            with (
                self.subTest(method=method),
                patch(f"oidc.stepup.cache.{method}", side_effect=error),
                self.assertLogs("oidc.stepup") as logs,
            ):
                # No nonce echo: the helper reads it through the cache.
                claims, _, reason = _redeem_with(
                    {"acr": "gold"}, "kc", state, echo_nonce=False
                )

                self.assertIsNone(claims)
                self.assertEqual(reason, "storage_failed")
                logged = "\n".join(logs.output)
                self.assertIn(f"could not {verb} the state (ConnectionError)", logged)
                self.assertNotIn(state, logged)
                self.assertEqual({record.exc_info for record in logs.records}, {None})
                self.assertNotIn("unknown or expired", logged)
                self.assertNotIn("already consumed", logged)
        claims, _, reason = _redeem_with({"acr": "gold"}, "kc", state)
        self.assertIsNotNone(claims)

    def test_a_state_that_expires_during_the_context_check_is_refused(self):
        """Database, file and local-memory caches acknowledge the delete of an
        expired entry, so the delete alone would let the code be exchanged
        after the state's deadline."""
        _, state = build_step_up_url("kc")
        clock = patch("time.time", return_value=time.time() + STEP_UP_STATE_TTL + 1)
        self.addCleanup(clock.stop)
        acknowledged = []
        real_delete = cache.delete

        def late_context_check(context):
            clock.start()
            return None

        def recording_delete(key, *args, **kwargs):
            acknowledged.append(real_delete(key, *args, **kwargs))
            return acknowledged[-1]

        with (
            patch.object(cache, "delete", side_effect=recording_delete),
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
            ) as exchange,
        ):
            claims, _, reason = redeem_step_up(
                "kc", "code", state, check_context=late_context_check
            )

        self.assertEqual(acknowledged, [True])
        self.assertEqual((claims, reason), (None, "state_unknown"))
        exchange.assert_not_called()

    def test_a_state_stored_without_a_deadline_is_refused(self):
        """A record with no expiry cannot show that it is still valid."""
        _, state = build_step_up_url("kc")
        key = _step_up_state_key(state)
        entry = {k: v for k, v in cache.get(key).items() if k != "expires_at"}
        cache.set(key, entry, 300)

        claims, _, reason = _redeem_with({"acr": "gold"}, "kc", state)

        self.assertEqual((claims, reason), (None, "state_unknown"))

    def test_a_state_of_the_wrong_shape_is_refused_before_it_is_spent(self):
        """A state without a numeric start time would skip the start-of-flow
        auth_time check, or raise after the state is spent. Every field the
        flow reads is checked before the delete, so each gives the same reason
        and leaves the state in the cache."""
        missing = object()
        cases = {
            "no started_at": ("started_at", missing),
            "a started_at that is not a number": ("started_at", "1700000000"),
            "a null started_at": ("started_at", None),
            "a bool started_at": ("started_at", True),
            "an infinite started_at": ("started_at", math.inf),
            "an expires_at that is not a number": ("expires_at", "soon"),
            "no code_verifier": ("code_verifier", missing),
            "a code_verifier that is not text": ("code_verifier", 5),
            "a blank nonce": ("nonce", ""),
        }
        for case, (field, value) in cases.items():
            _, state = build_step_up_url("kc")
            key = _step_up_state_key(state)
            entry = {k: v for k, v in cache.get(key).items() if k != field}
            if value is not missing:
                entry[field] = value
            cache.set(key, entry, 300)
            with (
                self.subTest(case),
                patch(
                    "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
                ) as exchange,
            ):
                claims, _, reason = redeem_step_up(
                    "kc", "code", state, check_context=_any_session
                )

                self.assertEqual((claims, reason), (None, "state_unknown"))
                exchange.assert_not_called()
                self.assertEqual(cache.get(key), entry)

        _, state = build_step_up_url("kc")
        self.assertIsNone(_redeem_with({"acr": "gold"}, "kc", state)[2])

    def test_the_state_is_single_use(self):
        """An outstanding state is a live authorisation; spending it twice
        would let one prompt satisfy two actions."""
        _, state = build_step_up_url("kc")
        _, _, first_reason = _redeem_with({"acr": "gold"}, "kc", state)
        self.assertIsNone(first_reason)

        claims, _, reason = _redeem_with({"acr": "gold"}, "kc", state)

        self.assertIsNone(claims)
        self.assertEqual(reason, "state_unknown")

    def test_two_racing_callbacks_cannot_both_exchange(self):
        """Both callbacks read the state before either deletes it, so only the
        delete can tell them apart.

        The hook runs a competing callback just before the first delete
        resolves. A redeem that ignored the delete's result would send two
        code exchanges for one state.
        """
        _, state = build_step_up_url("kc")
        claims = {"nonce": flow_nonce(state), "acr": "gold"}
        competitor = []
        entered = []
        real_delete = cache.delete

        def let_a_competitor_in(key, *args, **kwargs):
            if not entered:
                # Flag first: the competing callback goes through this hook.
                entered.append(True)
                competitor.append(
                    redeem_step_up("kc", "code", state, check_context=_any_session)
                )
            return real_delete(key, *args, **kwargs)

        with (
            provider_returns(claims),
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
                return_value={"id_token": "h.p.s"},
            ) as exchange,
            patch.object(cache, "delete", side_effect=let_a_competitor_in),
        ):
            first = redeem_step_up("kc", "code", state, check_context=_any_session)

        self.assertTrue(entered, "delete hook never fired; the race was not exercised")
        reasons = sorted([first[2], competitor[0][2]], key=str)
        self.assertEqual(reasons, [None, "state_unknown"])
        self.assertEqual(exchange.call_count, 1)

    def test_redemption_binds_to_the_state_s_auth_server(self):
        """The callback names the server, but the state decides it: a flow
        started for one server must not be redeemed with another's client."""
        _, state = build_step_up_url("kc")

        claims, _, reason = _redeem_with({"acr": "gold"}, "login-only", state)

        self.assertIsNone(claims)
        self.assertEqual(reason, "state_unknown")

    def test_a_callback_for_the_wrong_server_leaves_the_flow_open(self):
        """Otherwise a callback on the wrong provider route ends a flow that
        the correct route could still complete."""
        _, state = build_step_up_url("kc")
        wrong = _redeem_with({"acr": "gold"}, "login-only", state)
        self.assertEqual(wrong[2], "state_unknown")

        claims, _, reason = _redeem_with({"acr": "gold"}, "kc", state)

        self.assertIsNone(reason)
        self.assertEqual(claims["acr"], "gold")

    def test_a_state_with_no_auth_server_is_refused(self):
        """A state that names no server cannot be bound to one, and its
        context is not given to the caller."""
        _, state = build_step_up_url("kc", context={"user": 1})
        key = _step_up_state_key(state)
        entry = {k: v for k, v in cache.get(key).items() if k != "step_up_auth_server"}
        self.assertEqual(entry["context"], {"user": 1})
        cache.set(key, entry, 300)

        claims, context, reason = _redeem_with({"acr": "gold"}, "kc", state)

        self.assertIsNone(claims)
        self.assertEqual(context, {})
        self.assertEqual(reason, "state_unknown")

    def test_the_exchange_sends_the_verifier_for_the_url_s_challenge(self):
        """The exchange is mocked everywhere else, so a verifier from another
        flow would pass every test and fail against a real provider."""
        url, state = build_step_up_url("kc")
        challenge = parse_qs(urlparse(url).query)["code_challenge"][0]

        with (
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
                return_value={"id_token": "t"},
            ) as exchange,
            patch(
                "oidc.stepup.OpenIDClient.verify_and_decode_id_token",
                return_value={"acr": "gold"},
            ),
        ):
            redeem_step_up("kc", "code", state, check_context=_any_session)

        verifier = exchange.call_args.kwargs["code_verifier"]
        self.assertEqual(
            OpenIDClient("kc").generate_pkce_code_challenge(verifier), challenge
        )

    def test_the_exchange_reuses_the_authorize_requests_callback(self):
        """RFC 6749 4.1.3 requires the two to be identical. Sending the login
        callback here, after asking with the step-up one, is rejected."""
        _, state = build_step_up_url("kc")

        with (
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
                return_value={"id_token": "t"},
            ) as exchange,
            patch(
                "oidc.stepup.OpenIDClient.verify_and_decode_id_token", return_value={}
            ),
        ):
            redeem_step_up("kc", "code", state, check_context=_any_session)

        self.assertEqual(
            exchange.call_args.kwargs["redirect_uri"],
            "https://app.example/stepup/callback",
        )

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

    def test_an_auth_time_in_the_second_the_flow_began_is_accepted(self):
        """Providers send auth_time in whole seconds, so an authentication
        later in that same second arrives as the start time rounded down."""
        started_at = 1_000_000.75
        state = _start_flow_at(started_at)

        claims, _, reason = _redeem_with(
            {"acr": "gold", "auth_time": math.floor(started_at)}, "kc", state
        )

        self.assertIsNone(reason)
        self.assertEqual(claims["acr"], "gold")

    def test_an_auth_time_one_second_before_the_flow_is_refused(self):
        """A provider that ignores max_age=0 can return a session from a few
        seconds earlier. Only rounding is allowed by default."""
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
        """auth_time may fall before the start by the skew and no more."""
        started_at = 1_000_000.75
        edge = math.floor(started_at) - 30
        within = _redeem_with(
            {"acr": "gold", "auth_time": edge}, "kc", _start_flow_at(started_at)
        )
        beyond = _redeem_with(
            {"acr": "gold", "auth_time": edge - 1}, "kc", _start_flow_at(started_at)
        )

        self.assertIsNone(within[2])
        self.assertEqual(beyond[2], "auth_time_stale")

    def test_a_skew_as_long_as_the_age_limit_is_no_allowance(self):
        """Otherwise a session from before the flow passes both checks."""
        started_at = 1_000_000.75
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
                _start_flow_at(started_at),
            )

        self.assertEqual(reason, "auth_time_stale")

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
        it must not accept a value that is present but not a number. The
        positive half is a numeric auth_time in the flow, which passes."""
        started_at = time.time() - 10
        before = math.floor(started_at) - 1
        for require in (True, False):
            block = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": require}
            servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}
            with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
                self.assertIs(step_up_config("kc")["REQUIRE_AUTH_TIME"], require)
                fresh = _redeem_with(
                    {"acr": "gold", "auth_time": math.ceil(started_at)},
                    "kc",
                    _start_flow_at(started_at),
                )
                self.assertIsNone(fresh[2])
                for value in (str(before), True):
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
        """An auth_time after the flow started is fresh."""
        _, state = build_step_up_url("kc")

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
        one over 250 characters. The callback passes the state on as sent."""
        with self.assertRaises(InvalidCacheKey):
            cache.get(_step_up_state_key("a b"))
        _, good = build_step_up_url("kc")
        self.assertEqual(step_up_state_auth_server(good), "kc")

        for state in ("a b", "x" * 300, "\x00" * 43, "", None):
            with self.subTest(state=state):
                self.assertIsNone(step_up_state_auth_server(state))
                self.assertEqual(
                    redeem_step_up("kc", "code", state, check_context=_any_session),
                    (None, {}, "state_unknown"),
                )

        self.assertIsNone(_redeem_with({"acr": "gold"}, "kc", good)[2])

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


@needs_test_redis
@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestRedeemStepUpOnRedis(TestCase):
    """Single use of the state on a cache that other processes share."""

    def setUp(self):
        use_test_redis(self)

    test_the_state_is_single_use = TestRedeemStepUp.test_the_state_is_single_use
    test_two_racing_callbacks_cannot_both_exchange = (
        TestRedeemStepUp.test_two_racing_callbacks_cannot_both_exchange
    )
