"""Tests for module oidc.stepup: redeem the step-up callback"""

import math
import time
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from django.core.cache import cache
from django.test import TestCase
from django.test.utils import override_settings

from oidc.client import OpenIDClient
from oidc.stepup import (
    STEP_UP_STATE_TTL,
    _step_up_state_key,
    build_step_up_url,
    redeem_step_up,
    step_up_config,
    step_up_state_auth_server,
)
from tests.caches import needs_test_redis, use_test_redis
from tests.error_reports import escaped_frames, reported_locals
from tests.stepup_fixtures import (
    KEYCLOAK,
    SERVERS,
    ClearsCache,
    _any_session,
    _redeem_with,
    flow_nonce,
    provider_returns,
)


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestRedeemStepUp(ClearsCache, TestCase):
    """Tests for function redeem_step_up"""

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

    def test_the_exchange_sends_its_secrets_in_the_body_in_query_mode(self):
        """With REQUEST_MODE "query", login sends the token request in the
        URL, and access logs keep it. The step-up exchange sends the code,
        the verifier and the client secret in the body in every mode. The
        login exchange keeps the query, as tests/test_client.py shows."""
        servers = {**SERVERS, "kc": {**KEYCLOAK, "REQUEST_MODE": "query"}}
        response = MagicMock(status_code=200)
        response.json.return_value = {"id_token": "h.p.s"}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(OpenIDClient("kc").request_mode, "query")
            _, state = build_step_up_url("kc")
            verifier = cache.get(_step_up_state_key(state))["code_verifier"]
            claims = {"nonce": flow_nonce(state), "acr": "gold"}
            with (
                patch("oidc.client.requests.post", return_value=response) as post,
                patch.object(
                    OpenIDClient, "verify_and_decode_id_token", return_value=claims
                ),
            ):
                redeemed, _, reason = redeem_step_up(
                    "kc", "the-code", state, check_context=_any_session
                )

        self.assertIsNone(reason)
        self.assertEqual(redeemed["acr"], "gold")
        sent = post.call_args.kwargs
        self.assertIsNone(sent["params"])
        self.assertEqual(sent["data"]["code"], "the-code")
        self.assertEqual(sent["data"]["code_verifier"], verifier)
        self.assertEqual(sent["data"]["client_secret"], KEYCLOAK["CLIENT_SECRET"])

    def test_client_settings_broken_mid_flow_are_client_unconfigured(self):
        """The settings can change while the user is at the provider. The
        reason must name the settings, not the provider. No token request
        is sent. The positive half is the query mode test above."""
        _, state = build_step_up_url("kc")
        broken = {**SERVERS, "kc": {**KEYCLOAK, "NONCE_CACHE_TIMEOUT": None}}
        with (
            override_settings(OPENID_CONNECT_AUTH_SERVERS=broken),
            patch("oidc.client.requests.post") as post,
            self.assertLogs("oidc.stepup", "ERROR"),
        ):
            claims, _, reason = redeem_step_up(
                "kc", "code", state, check_context=_any_session
            )

        self.assertEqual((claims, reason), (None, "client_unconfigured"))
        post.assert_not_called()

    def test_an_issuer_removed_mid_flow_is_client_unconfigured(self):
        """Without ISSUER, the ID token check does not compare iss, so a
        token from another tenant would pass. No token request is sent."""
        for issuer in (None, "https://login.example/{tenantid}/v2.0"):
            _, state = build_step_up_url("kc")
            broken = {**SERVERS, "kc": {**KEYCLOAK, "ISSUER": issuer}}
            with (
                self.subTest(issuer=issuer),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=broken),
                patch("oidc.client.requests.post") as post,
                self.assertLogs("oidc.stepup", "ERROR"),
            ):
                claims, _, reason = redeem_step_up(
                    "kc", "code", state, check_context=_any_session
                )

                self.assertEqual((claims, reason), (None, "client_unconfigured"))
                post.assert_not_called()

    def test_a_plain_http_provider_endpoint_set_mid_flow_is_refused(self):
        """The token request carries the code, the PKCE verifier and the
        client secret, and the JWKS keys verify the token. Neither is sent
        or fetched over plain http to a host that is not loopback."""
        for name in ("TOKEN_ENDPOINT", "JWKS_ENDPOINT"):
            _, state = build_step_up_url("kc")
            plain = KEYCLOAK[name].replace("https://", "http://")
            broken = {**SERVERS, "kc": {**KEYCLOAK, name: plain}}
            with (
                self.subTest(name=name),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=broken),
                patch("oidc.client.requests.post") as post,
                patch("oidc.client.requests.get") as get,
                self.assertLogs("oidc.stepup", "ERROR"),
            ):
                self.assertEqual(OpenIDClient("kc").__dict__[name.lower()], plain)
                claims, _, reason = redeem_step_up(
                    "kc", "code", state, check_context=_any_session
                )

                self.assertEqual((claims, reason), (None, "client_unconfigured"))
                post.assert_not_called()
                get.assert_not_called()

    def test_a_provider_changed_mid_flow_is_refused_before_the_exchange(self):
        """A rollout can point the alias at another provider while the user
        is at the first one. The code and the PKCE verifier must not go to
        the new token endpoint. The positive half is the query mode test."""
        changes = {
            "ISSUER": "https://other.example/realms/r",
            "CLIENT_ID": "other-app",
            "TOKEN_ENDPOINT": "https://other.example/realms/r/token",
        }
        for name, value in changes.items():
            _, state = build_step_up_url("kc")
            moved = {**SERVERS, "kc": {**KEYCLOAK, name: value}}
            with (
                self.subTest(name=name),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=moved),
                patch("oidc.client.requests.post") as post,
                self.assertLogs("oidc.stepup", "WARNING"),
            ):
                claims, _, reason = redeem_step_up(
                    "kc", "code", state, check_context=_any_session
                )

                self.assertEqual((claims, reason), (None, "state_unknown"))
                post.assert_not_called()

    def test_a_state_without_the_stored_provider_is_refused(self):
        """A state stored before the provider was recorded cannot show that
        the provider is the same. A fresh step-up is cheap."""
        for name in ("issuer", "client_id", "token_endpoint"):
            _, state = build_step_up_url("kc")
            key = _step_up_state_key(state)
            stored = cache.get(key)
            self.assertIn(name, stored)
            cache.set(key, {k: v for k, v in stored.items() if k != name}, 300)
            with (
                self.subTest(name=name),
                patch("oidc.client.requests.post") as post,
                self.assertLogs("oidc.stepup", "WARNING"),
            ):
                claims, _, reason = redeem_step_up(
                    "kc", "code", state, check_context=_any_session
                )

                self.assertEqual((claims, reason), (None, "state_unknown"))
                post.assert_not_called()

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
        and no code. No token request goes out. A blank code is no code, in
        the same order: the state is spent first."""
        for code in (None, "", "  ", "\t\n"):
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
        not let the callback go on to the exchange. A refusal that is not
        text, such as ``True``, is no reason, so the reason is
        ``state_unbound``."""
        for refusal in (False, "", 0, [], {}, True, 1, ["no"]):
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
                self.assertNotIn("unknown, expired or malformed", logged)
                self.assertNotIn("already spent", logged)
        claims, _, reason = _redeem_with({"acr": "gold"}, "kc", state)
        self.assertIsNotNone(claims)

    def test_a_delete_that_the_cache_cannot_make_durable_is_refused(self):
        """A cache that confirms a delete that it does not make, or a database
        cache in a transaction that can roll the delete back, cannot prove
        that the state is spent. The callback refuses before the code
        exchange and keeps the state."""
        for target, value, logged in (
            ("cache_problems", ["no acks"], "no acks"),
            ("cache_is_in_a_transaction", True, "not in autocommit mode"),
        ):
            with self.subTest(target=target):
                _, state = build_step_up_url("kc")
                with (
                    patch(f"oidc.stepup.{target}", return_value=value),
                    patch("oidc.stepup._exchange") as exchange,
                    self.assertLogs("oidc.stepup", "ERROR") as logs,
                ):
                    claims, _, reason = _redeem_with(
                        {"acr": "gold"}, "kc", state, echo_nonce=False
                    )

                self.assertIsNone(claims)
                self.assertEqual(reason, "storage_failed")
                exchange.assert_not_called()
                self.assertIn(logged, "\n".join(logs.output))
                self.assertIsNotNone(cache.get(_step_up_state_key(state)))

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


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestRedeemStepUpLogs(ClearsCache, TestCase):
    """Each refusal of redeem_step_up below logs one line that names the
    auth server, and holds no state."""

    def _logged(self, auth_server, state, claims=None, code="code", context=None):
        """The reason and the log lines of one redeem."""
        claims = {"nonce": flow_nonce(state), "acr": "gold", **(claims or {})}
        with (
            provider_returns(claims),
            self.assertLogs("oidc.stepup", "INFO") as logs,
        ):
            _, _, reason = redeem_step_up(
                auth_server, code, state, check_context=lambda _: context
            )
        self.assertNotIn(state, "\n".join(logs.output))
        return reason, logs.output

    def test_each_refusal_names_the_auth_server(self):
        """An operator with more than one step-up server can then find the
        server that refused."""
        started = time.time() - 10
        cases = {
            "a malformed state": ("kc", "not a token", {}, "state_unknown"),
            "an unknown state": ("kc", "a" * 43, {}, "state_unknown"),
            "no code": ("kc", None, {}, "code_absent"),
            "another nonce": ("kc", "code", {"nonce": "x"}, "nonce_mismatch"),
            "a stale auth_time": (
                "kc",
                "code",
                {"auth_time": math.floor(started) - 1},
                "auth_time_stale",
            ),
        }
        for case, (server, code, claims, expected) in cases.items():
            with self.subTest(case):
                _, state = build_step_up_url("kc")
                if case == "a malformed state" or case == "an unknown state":
                    state = code
                    code = "code"
                key = _step_up_state_key(state)
                if cache.get(key):
                    cache.set(key, {**cache.get(key), "started_at": started}, 300)

                reason, output = self._logged(server, state, claims, code=code)

                self.assertEqual(reason, expected)
                self.assertEqual(len(output), 1, output)
                self.assertIn("'kc'", output[0])

    def test_a_spent_or_expired_state_names_the_auth_server(self):
        """The second callback for one state, and a state past its
        deadline, are refused."""
        _, state = build_step_up_url("kc")
        _redeem_with({"acr": "gold"}, "kc", state)
        reason, output = self._logged("kc", state)
        self.assertEqual(reason, "state_unknown")
        self.assertIn("'kc'", output[-1])
        _, state = build_step_up_url("kc")
        key = _step_up_state_key(state)
        cache.set(key, {**cache.get(key), "expires_at": time.time() - 1}, 300)

        reason, output = self._logged("kc", state)

        self.assertEqual(reason, "state_unknown")
        self.assertEqual(len(output), 1, output)
        self.assertIn("'kc'", output[0])

    def test_a_callback_for_another_server_names_that_server(self):
        """The state stays, and the log names the server of the callback."""
        _, state = build_step_up_url("kc")

        reason, output = self._logged("login-only", state)

        self.assertEqual(reason, "state_unknown")
        self.assertEqual(len(output), 1, output)
        self.assertIn("'login-only'", output[0])

    def test_a_context_refusal_logs_one_line_with_the_server(self):
        """The line gives the server and the reason, at WARNING. The reason
        goes to the opener, so it is not a secret."""
        _, state = build_step_up_url("kc")

        reason, output = self._logged("kc", state, context="state_user_mismatch")

        self.assertEqual(reason, "state_user_mismatch")
        self.assertEqual(len(output), 1, output)
        self.assertTrue(output[0].startswith("WARNING:oidc.stepup:"), output)
        self.assertIn("'kc'", output[0])
        self.assertIn("state_user_mismatch", output[0])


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


class TestStepUpConfig(TestCase):
    """Tests for function step_up_config"""

    def test_a_step_up_block_that_is_not_a_dict_is_empty(self):
        """The settings can change after a flow starts. A block of another
        type, even a true one, must not reach ``config.get``."""
        for block in (None, "x", ["gold"], 7):
            servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}
            with (
                self.subTest(block=block),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(step_up_config("kc"), {})

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
    def test_a_step_up_block_that_is_a_dict_is_given_as_it_is(self):
        """The counterpart of the test above."""
        self.assertEqual(step_up_config("kc"), KEYCLOAK["STEP_UP"])
