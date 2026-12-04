"""Tests for module oidc.stepup"""

import json
import math
import re
import time
import unittest
import uuid
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, quote, urlparse

from django.core.cache import cache
from django.core.cache.backends.base import InvalidCacheKey
from django.test import TestCase
from django.test.utils import override_settings

from oidc import stepup
from oidc.client import NonceVerificationFailed, OpenIDClient
from oidc.stepup import (
    AUTH_TIME_LEEWAY_SECONDS,
    STEP_UP_STATE_TTL,
    CacheWriteFailed,
    _step_up_state_key,
    binds_to_email_field,
    build_step_up_url,
    find_step_up_auth_server,
    parse_levels,
    redeem_step_up,
    render_step_up_popup,
    seconds_setting,
    step_up_config,
    step_up_redirect_uri,
    step_up_state_auth_server,
    subject_binding,
    verify_assurance,
    verify_email_verified,
    verify_subject,
)
from tests.caches import needs_test_redis, use_test_redis
from tests.error_reports import escaped_frames, reported_locals

README_PATH = Path(__file__).resolve().parent.parent / "README.md"


def _any_session(context):
    """Accepts the stored context. The session binding has its own tests."""
    return None


# Keycloak's shape: emits acr, driven by the realm's acr.loa.map.
KEYCLOAK = {
    "AUTHORIZATION_ENDPOINT": (
        "https://kc.example/realms/r/protocol/openid-connect/auth"
    ),
    "CLIENT_ID": "app",
    "CLIENT_SECRET": "secret",
    "JWKS_ENDPOINT": "https://kc.example/realms/r/protocol/openid-connect/certs",
    "TOKEN_ENDPOINT": "https://kc.example/realms/r/protocol/openid-connect/token",
    "SCOPE": "openid profile email",
    "REDIRECT_URI": "https://app.example/oidc/kc/callback",
    "USE_PKCE": True,
    "STEP_UP": {
        "CLAIM": "acr",
        "SATISFIED_BY": ["gold"],
        "MAX_AGE": 0,
        "MAX_AUTH_AGE_SECONDS": 300,
        "REQUIRE_AUTH_TIME": True,
        "SUBJECT_CLAIM": "email",
        "REDIRECT_URI": "https://app.example/stepup/callback",
    },
}

SERVERS = {"login-only": {**KEYCLOAK, "STEP_UP": {}}, "kc": KEYCLOAK}

# A second step-up server that identifies people by username, not email.
BY_USERNAME = {
    **KEYCLOAK,
    "STEP_UP": {**KEYCLOAK["STEP_UP"], "SUBJECT_CLAIM": "preferred_username"},
}


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestBuildStepUpUrl(TestCase):
    """Tests for function build_step_up_url"""

    def setUp(self):
        cache.clear()

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {k: v for k, v in KEYCLOAK.items() if k != "TOKEN_ENDPOINT"}
        }
    )
    def test_a_server_without_a_token_endpoint_is_refused(self):
        """Step-up always redeems a code, so the user would prove a factor
        for a flow that cannot complete."""
        with patch("oidc.stepup.add_to_cache") as store:
            with self.assertRaisesMessage(ValueError, "TOKEN_ENDPOINT"):
                build_step_up_url("kc")

        store.assert_not_called()

    def test_a_token_endpoint_that_is_not_an_http_url_is_refused(self):
        """The code exchange would fail after the provider prompt."""
        for endpoint in ("kc.example/token", "/token", "ftp://kc.example/token"):
            servers = {"kc": {**KEYCLOAK, "TOKEN_ENDPOINT": endpoint}}
            with (
                self.subTest(endpoint=endpoint),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "TOKEN_ENDPOINT"):
                    build_step_up_url("kc")

                store.assert_not_called()

    def test_an_authorization_endpoint_that_is_not_an_http_url_is_refused(self):
        """The popup would resolve a relative URL against the application's
        origin, and the flow would fail before it reaches the provider."""
        for endpoint in (
            "/authorize",
            "kc.example/auth",
            "ftp://kc.example/auth",
            "https://[kc.example/auth",
        ):
            servers = {"kc": {**KEYCLOAK, "AUTHORIZATION_ENDPOINT": endpoint}}
            with (
                self.subTest(endpoint=endpoint),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "AUTHORIZATION_ENDPOINT"):
                    build_step_up_url("kc")

                store.assert_not_called()

    def test_an_endpoint_with_padding_credentials_or_a_bad_host_is_refused(self):
        """Padding is not part of the URL that the provider serves. User
        credentials in the authorization endpoint go into the browser's
        address bar and history. A host with a space is not a host."""
        for setting in ("AUTHORIZATION_ENDPOINT", "TOKEN_ENDPOINT"):
            good = KEYCLOAK[setting]
            for endpoint in (
                f"{good} ",
                f" {good}",
                good.replace("https://", "https://user:pass@"),
                good.replace("kc.example", "k c.example"),
            ):
                servers = {"kc": {**KEYCLOAK, setting: endpoint}}
                with (
                    self.subTest(setting=setting, endpoint=endpoint),
                    override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                    patch("oidc.stepup.add_to_cache") as store,
                ):
                    with self.assertRaisesMessage(ValueError, setting):
                        build_step_up_url("kc")

                    store.assert_not_called()

    def test_an_endpoint_with_a_port_and_a_path_is_accepted(self):
        """The counterpart of the test above. A port and a path are part of
        a valid endpoint, and the authorization URL keeps both."""
        servers = {
            "kc": {
                **KEYCLOAK,
                "AUTHORIZATION_ENDPOINT": "https://kc.example:8443/realms/r/auth",
                "TOKEN_ENDPOINT": "http://10.0.0.5:8080/realms/r/token",
            }
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            url, _ = build_step_up_url("kc")

        parts = urlparse(url)
        self.assertEqual(parts.netloc, "kc.example:8443")
        self.assertEqual(parts.path, "/realms/r/auth")

    def test_a_callback_uri_the_system_check_refuses_is_refused(self):
        """System checks may not have run. The provider would refuse the
        request, or send the user where the state cannot be redeemed."""
        for uri in (
            "/stepup/callback",
            "https://app.example/stepup/callback#done",
            KEYCLOAK["REDIRECT_URI"],
            "https://app.example/oidc/kc/callback/step-up",
        ):
            with (
                self.subTest(uri=uri),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=_with_redirect_uri(uri)),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "REDIRECT_URI"):
                    build_step_up_url("kc")

                store.assert_not_called()

        _, state = build_step_up_url("kc")
        self.assertEqual(step_up_state_auth_server(state), "kc")

    def test_a_claim_or_prompt_the_system_check_refuses_is_refused(self):
        """System checks may not have run. The callback would refuse every
        token after the user proves a factor, and ``prompt=none`` lets the
        provider show no factor at all."""
        configured = KEYCLOAK["STEP_UP"]
        without_claim = {k: v for k, v in configured.items() if k != "CLAIM"}
        for setting, step_up in (
            ("CLAIM", without_claim),
            ("CLAIM", {**configured, "CLAIM": "acr "}),
            ("PROMPT", {**configured, "PROMPT": 5}),
            ("PROMPT", {**configured, "PROMPT": "none"}),
            ("PROMPT", {**configured, "PROMPT": "login none"}),
        ):
            servers = {"kc": {**KEYCLOAK, "STEP_UP": step_up}}
            with (
                self.subTest(step_up=step_up),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, setting):
                    build_step_up_url("kc")

                store.assert_not_called()

        _, state = build_step_up_url("kc")
        self.assertEqual(step_up_state_auth_server(state), "kc")

    def test_a_subject_binding_the_system_check_refuses_is_refused(self):
        """System checks may not have run. The callback would fail with a
        TypeError after the user proves a factor."""
        configured = KEYCLOAK["STEP_UP"]
        for setting, value in (
            ("SUBJECT_CLAIM", ["email"]),
            ("SUBJECT_CLAIM", " email"),
            ("SUBJECT_FIELD", ["email"]),
            ("SUBJECT_FIELD", 5),
        ):
            servers = {"kc": {**KEYCLOAK, "STEP_UP": {**configured, setting: value}}}
            with (
                self.subTest(setting=setting, value=value),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, setting):
                    build_step_up_url("kc")

                store.assert_not_called()

        _, state = build_step_up_url("kc")
        self.assertEqual(step_up_state_auth_server(state), "kc")

    def test_a_step_up_block_that_is_not_a_dict_is_refused(self):
        """With the same words as the oidc.E003 check, not an AttributeError."""
        for block in ("yes", ["acr"]):
            servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}
            with (
                self.subTest(block=block),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "STEP_UP must be a dict"):
                    build_step_up_url("kc")

                store.assert_not_called()

    def test_the_state_lasts_for_the_configured_ttl(self):
        """A user whose factor takes longer than five minutes, such as an
        email code, needs a longer TTL. The default stays five minutes."""
        for ttl, expected in ((None, 300), (900, 900), ("900", 900)):
            step_up = {**KEYCLOAK["STEP_UP"], "STATE_TTL_SECONDS": ttl}
            servers = {"kc": {**KEYCLOAK, "STEP_UP": step_up}}
            with (
                self.subTest(ttl=ttl),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                build_step_up_url("kc")

                _key, stored, timeout, _what = store.call_args.args
                self.assertEqual(timeout, expected)
                self.assertEqual(stored["expires_at"] - stored["started_at"], expected)

    def test_a_state_ttl_the_system_check_refuses_is_refused(self):
        """System checks may not have run. A state that never expires is a
        live authorisation that waits for ever."""
        for ttl in (0, -1, True, "5 min", 1.5, 86401):
            step_up = {**KEYCLOAK["STEP_UP"], "STATE_TTL_SECONDS": ttl}
            servers = {"kc": {**KEYCLOAK, "STEP_UP": step_up}}
            with (
                self.subTest(ttl=ttl),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "STATE_TTL_SECONDS"):
                    build_step_up_url("kc")

                store.assert_not_called()

        _, state = build_step_up_url("kc")
        self.assertEqual(step_up_state_auth_server(state), "kc")

    def test_an_error_report_from_the_builder_hides_the_flow_secrets(self):
        """The report does not show the PKCE verifier, the state or the
        nonce."""
        with patch("oidc.stepup.add_to_cache", side_effect=CacheWriteFailed("x")):
            frames = escaped_frames(
                lambda: build_step_up_url("kc"),
                CacheWriteFailed,
                "build_step_up_url",
            )

        secrets_held = {
            name: frames[0].f_locals[name] for name in ("verifier", "state", "nonce")
        }
        self.assertTrue(all(secrets_held.values()))
        reported = str(reported_locals(frames[0]))
        for value in secrets_held.values():
            self.assertNotIn(value, reported)

    def test_it_demands_a_fresh_authentication(self):
        """Without max_age the provider answers from the existing session,
        returns the assurance claim, and prompts the user for nothing."""
        url, _ = build_step_up_url("kc")

        self.assertEqual(parse_qs(urlparse(url).query)["max_age"], ["0"])

    def test_it_asks_for_auth_time(self):
        """WSO2 Identity Server re-prompts on max_age=0 but treats 0 as "not
        sent" when building the ID token, so auth_time is left out and the
        freshness check refuses every step-up."""
        url, _ = build_step_up_url("kc")

        claims = parse_qs(urlparse(url).query)["claims"]
        self.assertEqual(
            json.loads(claims[0]), {"id_token": {"auth_time": {"essential": True}}}
        )

    def test_it_keeps_the_claims_the_endpoint_requests(self):
        """A subject claim released only on request would be left out of the
        ID token, and the subject check would refuse."""
        configured = {
            "id_token": {"employee_id": {"essential": True}},
            "userinfo": {"name": None},
        }
        claims_query = quote(json.dumps(configured))
        endpoint = f"{KEYCLOAK['AUTHORIZATION_ENDPOINT']}?claims={claims_query}"

        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS={
                "kc": {**KEYCLOAK, "AUTHORIZATION_ENDPOINT": endpoint}
            }
        ):
            url, _ = build_step_up_url("kc")

        claims = parse_qs(urlparse(url).query)["claims"]
        self.assertEqual(len(claims), 1)
        self.assertEqual(
            json.loads(claims[0]),
            {
                "id_token": {
                    "employee_id": {"essential": True},
                    "auth_time": {"essential": True},
                },
                "userinfo": {"name": None},
            },
        )

    def test_unusable_endpoint_claims_are_replaced(self):
        """A value that is not a JSON object cannot be merged."""
        for value in ("not json", "[1]", '{"id_token": "x"}'):
            endpoint = f"{KEYCLOAK['AUTHORIZATION_ENDPOINT']}?claims={quote(value)}"
            with (
                self.subTest(value=value),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS={
                        "kc": {**KEYCLOAK, "AUTHORIZATION_ENDPOINT": endpoint}
                    }
                ),
            ):
                url, _ = build_step_up_url("kc")

                claims = json.loads(parse_qs(urlparse(url).query)["claims"][0])
                self.assertEqual(claims["id_token"], {"auth_time": {"essential": True}})

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {**KEYCLOAK, "STEP_UP": {**KEYCLOAK["STEP_UP"], "PROMPT": "login"}}
        }
    )
    def test_it_sends_a_configured_prompt(self):
        """Azure AD B2C documents prompt=login, not max_age, as the way to
        make the user sign in again instead of reusing the session."""
        url, _ = build_step_up_url("kc")

        self.assertEqual(parse_qs(urlparse(url).query)["prompt"], ["login"])

    def test_it_sends_no_prompt_unless_configured(self):
        """Only providers that ignore max_age need a prompt."""
        url, _ = build_step_up_url("kc")

        self.assertNotIn("prompt", parse_qs(urlparse(url).query))

    def test_it_asks_for_the_configured_level(self):
        """acr_values names the levels SATISFIED_BY accepts."""
        url, _ = build_step_up_url("kc")

        self.assertEqual(parse_qs(urlparse(url).query)["acr_values"], ["gold"])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {**KEYCLOAK, "STEP_UP": {**KEYCLOAK["STEP_UP"], "SATISFIED_BY": [2]}}
        }
    )
    def test_a_numeric_level_is_asked_for_as_text(self):
        """A level configured as an int is sent as text."""
        url, _ = build_step_up_url("kc")

        self.assertEqual(parse_qs(urlparse(url).query)["acr_values"], ["2"])

    def test_a_set_of_levels_is_asked_for_in_one_order(self):
        """Set order changes from process to process. Ten levels, so a set
        that is not sorted almost never comes out in order by chance."""
        names = [f"level-{number}" for number in range(10)]
        for levels in (set(names), frozenset(names)):
            servers = {
                "kc": {
                    **KEYCLOAK,
                    "STEP_UP": {**KEYCLOAK["STEP_UP"], "SATISFIED_BY": levels},
                }
            }
            with (
                self.subTest(levels=levels),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                url, _ = build_step_up_url("kc")

                self.assertEqual(
                    parse_qs(urlparse(url).query)["acr_values"], [" ".join(names)]
                )

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "STEP_UP": {**KEYCLOAK["STEP_UP"], "SATISFIED_BY": ["gold", None]},
            }
        }
    )
    def test_a_list_with_an_invalid_level_starts_no_flow(self):
        """The callback refuses every token for this list, so the user would
        prove a factor for nothing. No state is stored either."""
        with (
            patch("oidc.stepup.add_to_cache") as store,
            self.assertRaisesRegex(ValueError, "SATISFIED_BY"),
        ):
            build_step_up_url("kc")
        store.assert_not_called()

    def test_a_configured_max_age_is_sent(self):
        """Text of digits is sent as the int is."""
        for max_age in (600, "600"):
            servers = {
                "kc": {
                    **KEYCLOAK,
                    "STEP_UP": {**KEYCLOAK["STEP_UP"], "MAX_AGE": max_age},
                }
            }
            with (
                self.subTest(max_age=max_age),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                url, _ = build_step_up_url("kc")

                self.assertEqual(parse_qs(urlparse(url).query)["max_age"], ["600"])

    def test_a_max_age_that_is_not_valid_is_sent_as_zero(self):
        """A bad value must not lose the forced prompt."""
        for max_age in (True, -1, "0 ", float("nan"), 10**5, "9" * 5000):
            servers = {
                "kc": {
                    **KEYCLOAK,
                    "STEP_UP": {**KEYCLOAK["STEP_UP"], "MAX_AGE": max_age},
                }
            }
            with (
                self.subTest(max_age=max_age),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                url, _ = build_step_up_url("kc")

                self.assertEqual(parse_qs(urlparse(url).query)["max_age"], ["0"])

    def test_it_asks_for_the_servers_scope(self):
        """A bare ``openid`` drops the claim the subject check reads, and the
        step-up is then refused as unverifiable for every user."""
        url, _ = build_step_up_url("kc")

        self.assertEqual(
            parse_qs(urlparse(url).query)["scope"], ["openid profile email"]
        )

    def test_it_uses_the_step_up_callback_not_the_login_one(self):
        """The login callback establishes a session; a step-up must not
        re-establish one as a side effect of proving a factor."""
        url, _ = build_step_up_url("kc")

        self.assertEqual(
            parse_qs(urlparse(url).query)["redirect_uri"],
            ["https://app.example/stepup/callback"],
        )

    def test_it_sends_pkce(self):
        """The step-up request uses PKCE with S256."""
        url, _ = build_step_up_url("kc")
        query = parse_qs(urlparse(url).query)

        self.assertIn("code_challenge", query)
        self.assertEqual(query["code_challenge_method"], ["S256"])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {**KEYCLOAK, "PKCE_CODE_CHALLENGE_METHOD": "plain"}
        }
    )
    def test_the_challenge_method_names_the_s256_challenge_it_sends(self):
        """The challenge is always a SHA-256 digest. Naming the login's method
        instead would have the provider compare the verifier to it as plain
        text and reject the exchange."""
        url, _ = build_step_up_url("kc")

        self.assertEqual(
            parse_qs(urlparse(url).query)["code_challenge_method"], ["S256"]
        )

    def test_a_pkce_verifier_length_outside_the_rfc_range_is_refused(self):
        """RFC 7636 4.1 allows 43 to 128 characters. Login uses the length
        only with USE_PKCE, but step-up always does, so a bad length would
        fail the exchange after the user proves a factor. An accepted
        length is the length of the verifier that the flow stores."""
        self.assertNotIn("PKCE_CODE_VERIFIER_LENGTH", KEYCLOAK)
        for length, accepted in (
            (None, True),
            (42, False),
            (43, True),
            (128, True),
            (129, False),
            (0, False),
            (32, False),
            (True, False),
        ):
            server = {**KEYCLOAK}
            if length is not None:
                server["PKCE_CODE_VERIFIER_LENGTH"] = length
            with (
                self.subTest(length=length),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": server}),
            ):
                if accepted:
                    _, state = build_step_up_url("kc")
                    verifier = cache.get(_step_up_state_key(state))["code_verifier"]
                    self.assertEqual(len(verifier), length or 64)
                    continue
                with patch("oidc.stepup.add_to_cache") as store:
                    with self.assertRaisesMessage(
                        ValueError, "PKCE_CODE_VERIFIER_LENGTH"
                    ):
                        build_step_up_url("kc")

                store.assert_not_called()

    def test_the_state_carries_the_callers_context(self):
        """The provider returns to a URL, not to the control the user
        clicked, so intent has to survive the round trip."""
        _, state = build_step_up_url("kc", context={"audience": "reveal-key"})

        claims, context, reason = _redeem_with({"acr": "gold"}, "kc", state)

        self.assertIsNone(reason)
        self.assertEqual(context["audience"], "reveal-key")

    def test_the_nonce_is_kept_in_the_step_up_state_only(self):
        """In the login nonce cache, an open step-up nonce would satisfy the
        login callback's nonce check."""
        url, state = build_step_up_url("kc")
        nonce = parse_qs(urlparse(url).query)["nonce"][0]

        self.assertEqual(flow_nonce(state), nonce)
        self.assertIsNone(cache.get(nonce))

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "callback-only": {
                **KEYCLOAK,
                "STEP_UP": {
                    **KEYCLOAK["STEP_UP"],
                    "CLAIM": "amr",
                    "SATISFIED_BY": ["totp"],
                },
            }
        }
    )
    def test_a_server_read_through_amr_asks_for_no_acr_level(self):
        """acr_values names acr levels. A provider read through amr would be
        asked for an acr called "totp"."""
        url, _ = build_step_up_url("callback-only")

        self.assertNotIn("acr_values", parse_qs(urlparse(url).query))

    @override_settings(
        CACHES={"default": {"BACKEND": "tests.caches.RefusedWriteCache"}}
    )
    def test_a_state_the_cache_did_not_store_is_not_returned(self):
        """The user would prove a factor and then get state_unknown."""
        with self.assertRaises(CacheWriteFailed):
            build_step_up_url("kc")

    @override_settings(CACHES={"default": {"BACKEND": "tests.caches.UnreachableCache"}})
    def test_an_unreachable_cache_is_a_failed_write(self):
        """Callers handle CacheWriteFailed, so a lost connection must not
        reach them as another error."""
        with self.assertRaises(CacheWriteFailed):
            build_step_up_url("kc")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "AUTHORIZATION_ENDPOINT": (
                    "https://b2c.example/authorize?p=B2C_1_mfa&ui_locales=sw"
                ),
            }
        }
    )
    def test_the_authorization_endpoint_keeps_its_query(self):
        """A second "?" folds client_id into the last configured value, and
        the provider gets no client_id."""
        url, _ = build_step_up_url("kc")
        parts = urlparse(url)
        query = parse_qs(parts.query)

        self.assertEqual(parts.path, "/authorize")
        self.assertEqual(query["p"], ["B2C_1_mfa"])
        self.assertEqual(query["ui_locales"], ["sw"])
        self.assertEqual(query["client_id"], ["app"])
        self.assertEqual(query["max_age"], ["0"])
        self.assertEqual(query["response_mode"], ["query"])

    def test_an_endpoint_query_that_sets_a_request_parameter_is_refused(self):
        """With prompt=none from the query, the provider shows no prompt,
        so every step-up fails. With request_uri, the provider reads a
        request object and ignores the max_age, nonce and state that
        step-up sends. A response_mode=form_post would be a cross-site POST
        to a GET callback, without the session cookie."""
        base = "https://b2c.example/authorize"
        for query in (
            "prompt=none",
            "request_uri=x",
            "p=B2C_1_mfa&max_age=600",
            "response_mode=form_post",
        ):
            name = query.split("&")[-1].split("=")[0]
            servers = {"kc": {**KEYCLOAK, "AUTHORIZATION_ENDPOINT": f"{base}?{query}"}}
            with (
                self.subTest(query=query),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, name) as raised:
                    build_step_up_url("kc")

                self.assertIn("AUTHORIZATION_ENDPOINT", str(raised.exception))
                store.assert_not_called()

    def test_a_server_without_step_up_is_a_value_error(self):
        """Not a KeyError: callers catch ValueError for setup problems."""
        for auth_server in (None, "unknown", "login-only"):
            with (
                self.subTest(auth_server=auth_server),
                self.assertRaisesMessage(ValueError, "no STEP_UP block"),
            ):
                build_step_up_url(auth_server)

    def test_a_missing_step_up_callback_fails_loudly(self):
        """Falling back to the login callback would strand every step-up
        there: it looks the state up in the login namespace and refuses."""
        block = {k: v for k, v in KEYCLOAK["STEP_UP"].items() if k != "REDIRECT_URI"}
        self.assertTrue(block)
        self.assertTrue(KEYCLOAK["REDIRECT_URI"])
        servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}

        with (
            override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            patch("oidc.stepup.add_to_cache") as store,
        ):
            with self.assertRaisesMessage(ValueError, "REDIRECT_URI"):
                build_step_up_url("kc")

        store.assert_not_called()


def flow_nonce(state):
    """The nonce the step-up started as ``state`` sent, as a provider echoes it."""
    return (cache.get(_step_up_state_key(state)) or {}).get("nonce")


@contextmanager
def provider_returns(claims):
    """A provider whose ID token decodes to ``claims``.

    Only the signature check is skipped, so the client's nonce check runs.
    """
    with (
        patch(
            "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
            return_value={"id_token": "h.p.s"},
        ),
        patch("oidc.client.jwt.get_unverified_header", return_value={"kid": "k1"}),
        patch.object(
            OpenIDClient,
            "_retrieve_jwks_related_to_kid",
            return_value={"kty": "RSA"},
        ),
        patch("oidc.client.RSAAlgorithm.from_jwk"),
        patch("oidc.client.jwt.decode", return_value=claims),
    ):
        yield


def _redeem_with(claims, auth_server, state, echo_nonce=True):
    if echo_nonce:
        claims = {"nonce": flow_nonce(state), **claims}
    with provider_returns(claims):
        return redeem_step_up(auth_server, "code", state, check_context=_any_session)


def _start_flow_at(started_at, auth_server="kc"):
    """A step-up state whose flow started at ``started_at``."""
    _, state = build_step_up_url(auth_server)
    key = _step_up_state_key(state)
    cache.set(key, {**cache.get(key), "started_at": started_at}, 300)
    return state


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

    def test_an_auth_time_that_is_not_a_finite_number_is_invalid(self):
        """auth_time is a JSON number (OpenID Connect Core 2). Text of a
        fresh time is not one. Python treats True as 1, which would give
        auth_time_stale. NaN compares false both ways, so it would pass
        every age check. The opt-out accepts only a token with no
        auth_time, so it refuses these values too."""
        now = int(time.time())
        for require in (True, False):
            config = {**KEYCLOAK["STEP_UP"], "REQUIRE_AUTH_TIME": require}
            for value in (str(now), True, float("nan"), float("inf")):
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

    def test_a_missing_auth_time_does_not_satisfy(self):
        """Without auth_time the factor cannot be shown to be fresh."""
        satisfied, reason = verify_assurance({"acr": "gold"}, KEYCLOAK["STEP_UP"])

        self.assertFalse(satisfied)
        self.assertEqual(reason, "auth_time_absent")

    def test_wso2_answers_with_amr_as_authenticator_names(self):
        """Not RFC 8176 values, which is why the claim is configuration
        rather than a constant. The names are examples. The real names depend
        on the WSO2 version and authenticator, and come from a decoded
        token."""
        config = {
            "CLAIM": "amr",
            "SATISFIED_BY": ["TOTPAuthenticator"],
            "REQUIRE_AUTH_TIME": False,
        }

        stepped_up = {"amr": ["BasicAuthenticator", "TOTPAuthenticator"]}
        password_only = {"amr": ["IdentifierExecutor", "BasicAuthenticator"]}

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


class TestVerifySubject(TestCase):
    """Tests for function verify_subject"""

    def test_somebody_else_does_not(self):
        """The state is bound to the session that started the flow, so without
        this, finishing it as a different account mints the proof for the
        person who started it."""
        satisfied, reason = verify_subject(
            {"email": "bo@example.org"}, "ana@example.org", KEYCLOAK["STEP_UP"]
        )

        self.assertFalse(satisfied)
        self.assertEqual(reason, "subject_mismatch")

    def test_a_matching_subject_satisfies_whatever_the_casing(self):
        """Providers are inconsistent about email casing, and a capital
        letter is not a different person."""
        satisfied, _ = verify_subject(
            {"email": "ANA@Example.ORG"}, "ana@example.org", KEYCLOAK["STEP_UP"]
        )

        self.assertTrue(satisfied)

    def test_an_opaque_subject_must_match_exactly(self):
        """Some providers treat ``sub`` as case-sensitive. Two subjects that
        differ only by case can be two accounts. That holds when the subject
        is read into the email field too."""
        for config in (
            {"SUBJECT_CLAIM": "sub"},
            {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "email"},
        ):
            with self.subTest(config=config):
                self.assertEqual(
                    verify_subject({"sub": "AbC123"}, "abc123", config),
                    (False, "subject_mismatch"),
                )
                self.assertEqual(
                    verify_subject({"sub": "AbC123"}, "AbC123", config), (True, "")
                )

    def test_a_uuid_field_matches_the_uuid_in_the_claim(self):
        """A UUIDField user attribute is a UUID object. The text form of a
        UUID ignores case, so a provider that sends upper case still
        matches."""
        user_id = uuid.UUID("0f8fad5b-d9cb-469f-a165-70867728950e")
        config = {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "id"}
        for sub in (str(user_id), str(user_id).upper()):
            with self.subTest(sub=sub):
                self.assertEqual(
                    verify_subject({"sub": sub}, user_id, config), (True, "")
                )
        self.assertEqual(
            verify_subject({"sub": str(uuid.uuid4())}, user_id, config),
            (False, "subject_mismatch"),
        )

    def test_a_value_that_is_not_a_uuid_names_nobody(self):
        """It cannot be the user's UUID."""
        user_id = uuid.UUID("0f8fad5b-d9cb-469f-a165-70867728950e")
        config = {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "id"}
        for sub in ("0f8fad5b-d9cb-469f-a165-7086772895", "not-a-uuid", 5, None):
            with self.subTest(sub=sub):
                self.assertEqual(
                    verify_subject({"sub": sub}, user_id, config),
                    (False, "subject_unverifiable"),
                )

    def test_a_padded_email_address_does_not_match(self):
        """Login looks up the address as the token gives it, without regard
        to case. It does not trim the address, so a padded address does not
        resolve to the user."""
        self.assertEqual(
            verify_subject({"email": "Ana@Example.org"}, "ana@example.org", {}),
            (True, ""),
        )
        for claim, expected in (
            ("  Ana@Example.org ", "ana@example.org"),
            ("ana@example.org", " ana@example.org "),
        ):
            with self.subTest(claim=claim, expected=expected):
                self.assertEqual(
                    verify_subject({"email": claim}, expected, {}),
                    (False, "subject_mismatch"),
                )

    def test_a_boolean_never_matches(self):
        """Python treats True as an int, and str(True) is "True"."""
        config = {"SUBJECT_CLAIM": "sub"}
        for claim, expected in ((True, "True"), (False, "False"), ("True", True)):
            with self.subTest(claim=claim, expected=expected):
                self.assertEqual(
                    verify_subject({"sub": claim}, expected, config),
                    (False, "subject_unverifiable"),
                )

    def test_an_int_matches_its_text(self):
        """A provider can send a numeric sub, and a user field can be an
        int."""
        config = {"SUBJECT_CLAIM": "sub"}
        for claim, expected in ((5, "5"), ("5", 5)):
            with self.subTest(claim=claim, expected=expected):
                self.assertEqual(
                    verify_subject({"sub": claim}, expected, config), (True, "")
                )

    def test_a_blank_email_falls_back_to_the_emails_list(self):
        """As login does. Otherwise a user who can sign in fails step-up."""
        for email in ("", "  ", 5, None):
            with self.subTest(email=email):
                claims = {"email": email, "emails": ["ana@example.org"]}

                self.assertEqual(
                    verify_subject(claims, "ana@example.org", {}), (True, "")
                )

    def test_an_absent_claim_fails_closed(self):
        """Nothing to disagree with is not agreement."""
        satisfied, reason = verify_subject({}, "ana@example.org", KEYCLOAK["STEP_UP"])

        self.assertFalse(satisfied)
        self.assertEqual(reason, "subject_unverifiable")

    def test_an_absent_expected_value_fails_closed(self):
        """A user record with no value matches no token."""
        satisfied, reason = verify_subject(
            {"email": "ana@example.org"}, "", KEYCLOAK["STEP_UP"]
        )

        self.assertFalse(satisfied)
        self.assertEqual(reason, "subject_unverifiable")

    def test_the_default_falls_back_to_the_emails_list(self):
        """For providers such as Azure AD B2C that send only the list."""
        claims = {"emails": ["ana@example.org"]}

        self.assertTrue(verify_subject(claims, "ana@example.org", {})[0])

    def test_a_list_valued_claim_matches_any_member(self):
        """Azure AD B2C sends ``emails``, a list."""
        config = {"SUBJECT_CLAIM": "emails", "SUBJECT_FIELD": "email"}
        claims = {"emails": ["old@example.org", "ana@example.org"]}

        self.assertTrue(verify_subject(claims, "ana@example.org", config)[0])
        self.assertFalse(verify_subject(claims, "bo@example.org", config)[0])

    def test_a_list_names_nobody_for_a_claim_other_than_emails(self):
        """A multivalued attribute can hold another person's value too, so no
        member can name the user."""
        config = {"SUBJECT_CLAIM": "employee_id", "SUBJECT_FIELD": "employee_id"}
        for value in (["E1", "E2"], ("E1",)):
            with self.subTest(value=value):
                self.assertEqual(
                    verify_subject({"employee_id": value}, "E1", config),
                    (False, "subject_unverifiable"),
                )
        self.assertEqual(
            verify_subject({"employee_id": "E1"}, "E1", config), (True, "")
        )


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestFindStepUpAuthServer(TestCase):
    """Tests for function find_step_up_auth_server"""

    def test_it_picks_the_server_carrying_a_step_up_block(self):
        """A server with an empty STEP_UP block is skipped."""
        self.assertEqual(find_step_up_auth_server(), "kc")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"a": {"CLIENT_ID": "x"}})
    def test_it_reports_none_when_no_server_is_configured_for_step_up(self):
        """No STEP_UP block anywhere means no step-up server."""
        self.assertIsNone(find_step_up_auth_server())


class TestSubjectBinding(TestCase):
    """Step-up must identify people the same way login does."""

    def test_it_defaults_to_the_email_login_resolves_accounts_by(self):
        """Not the username: the default USER_UNIQUE_FILTER_FIELDS starts with
        it, but login never looks a user up by it."""
        self.assertEqual(subject_binding({}), ("email", "email"))

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"upn": "email"}}
    )
    def test_a_deployment_that_remaps_email_is_followed(self):
        """Login fills the email field from ``upn`` here, so the raw
        ``email`` claim is not what it trusts."""
        self.assertEqual(subject_binding({}), ("upn", "email"))

    def test_an_email_claim_alone_binds_the_email_field(self):
        """The email claim reads into the email field."""
        self.assertEqual(
            subject_binding({"SUBJECT_CLAIM": "email"}), ("email", "email")
        )

    def test_an_emails_claim_alone_binds_the_email_field(self):
        """Login reads the emails list into the email field."""
        binding = subject_binding({"SUBJECT_CLAIM": "emails"})

        self.assertEqual(binding, ("emails", "email"))

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"emails": "work_email"}}
    )
    def test_a_mapped_emails_claim_binds_its_mapped_field(self):
        """Login reads the list into ``work_email`` here, not into email."""
        binding = subject_binding({"SUBJECT_CLAIM": "emails"})

        self.assertEqual(binding, ("emails", "work_email"))

    def test_a_claim_alone_is_paired_with_its_mapped_field(self):
        """MAP_CLAIM_TO_MODEL gives the field for the claim."""
        binding = subject_binding({"SUBJECT_CLAIM": "preferred_username"})

        self.assertEqual(binding, ("preferred_username", "username"))

    def test_a_field_alone_is_paired_with_its_mapped_claim(self):
        """MAP_CLAIM_TO_MODEL gives the claim for the field."""
        binding = subject_binding({"SUBJECT_FIELD": "username"})

        self.assertEqual(binding, ("preferred_username", "username"))

    def test_an_explicit_claim_still_wins(self):
        """For providers whose step-up token carries a different claim than
        their login token."""
        binding = subject_binding({"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "id"})

        self.assertEqual(binding, ("sub", "id"))

    def test_email_is_read_when_email_and_emails_both_map_to_the_field(self):
        """``email`` falls back to ``emails``, but ``emails`` does not fall
        back to ``email``. So a provider that sends only ``email`` would
        always be refused."""
        for mapping in (
            {"email": "email", "emails": "email"},
            {"emails": "email", "email": "email"},
        ):
            with (
                self.subTest(mapping=mapping),
                override_settings(
                    OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": mapping}
                ),
            ):
                self.assertEqual(subject_binding({}), ("email", "email"))
                self.assertTrue(verify_subject({"email": "a@x.org"}, "a@x.org", {})[0])
                self.assertTrue(
                    verify_subject({"emails": ["a@x.org"]}, "a@x.org", {})[0]
                )

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={
            "MAP_CLAIM_TO_MODEL": {"email": "email", "upn": "email"}
        }
    )
    def test_email_does_not_replace_another_claim_mapped_later(self):
        """Only ``emails`` gives way to ``email``. The last mapping still
        wins over any other claim, such as Entra ID's ``upn``."""
        self.assertEqual(subject_binding({}), ("upn", "email"))

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"emails": "email"}}
    )
    def test_emails_alone_is_read_when_only_it_maps_to_the_field(self):
        """Step-up follows the mapping. Login cannot use it: it puts the list
        in the email field, then drops it because it is not a string. Login
        reads an unmapped emails list instead."""
        self.assertEqual(subject_binding({}), ("emails", "email"))

    def test_verify_subject_reads_the_defaulted_claim(self):
        """With no settings, the email claim names the user."""
        claims = {"email": "ana@example.org", "preferred_username": "bo"}

        self.assertTrue(verify_subject(claims, "ana@example.org", {})[0])
        self.assertFalse(verify_subject(claims, "bo", {})[0])


class TestBindsToEmailField(TestCase):
    """Whether the binding reads into the email field, whatever the claim."""

    def test_the_default_binding_reads_into_the_email_field(self):
        """Login resolves accounts by email, so step-up does too."""
        self.assertTrue(binds_to_email_field({}))

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"upn": "email"}}
    )
    def test_a_claim_remapped_onto_the_email_field_reads_into_it(self):
        """True although the provider may never verify ``upn``."""
        self.assertTrue(binds_to_email_field({"SUBJECT_CLAIM": "upn"}))

    def test_a_username_field_is_not_the_email_field(self):
        """An application can warn about a binding it cannot protect."""
        self.assertFalse(binds_to_email_field({"SUBJECT_FIELD": "username"}))


class TestPopupRendering(TestCase):
    """Tests for function render_step_up_popup"""

    def test_it_posts_the_grant_to_the_configured_origin(self):
        """A string result is the grant."""
        html = render_step_up_popup("https://app.example", grant="g-1")

        self.assertIn('"https://app.example"', html)
        self.assertIn('"grant": "g-1"', html)

    def test_a_result_that_is_not_a_string_is_not_sent_as_a_grant(self):
        """``"True"`` or a dict as text could pass for a grant."""
        for result in (True, {"g": 1}, 7):
            with self.subTest(result=result):
                html = render_step_up_popup("https://app.example", grant=result)

                self.assertIn('"verified": true', html)
                self.assertNotIn('"grant"', html)

    def test_it_reports_a_failure_without_a_grant(self):
        """A refusal sends its reason to the opener, and never a grant or a
        success, even when a grant is passed."""
        html = render_step_up_popup(
            "https://app.example", grant="g-1", reason="claim_absent"
        )

        self.assertIn('"error": "claim_absent"', html)
        self.assertNotIn('"verified"', html)
        self.assertNotIn('"grant"', html)
        self.assertNotIn("g-1", html)

    def test_an_empty_or_non_text_reason_is_a_refusal(self):
        """As in redeem_step_up, a refusal without a usable reason is
        ``state_unbound``. It is never sent as a success."""
        for reason in ("", False, 0, 7):
            with self.subTest(reason=reason):
                html = render_step_up_popup(
                    "https://app.example", grant="g-1", reason=reason
                )

                self.assertIn('"error": "state_unbound"', html)
                self.assertNotIn('"verified"', html)
                self.assertNotIn('"grant"', html)

    def test_a_verified_step_up_with_no_grant_is_not_a_failure(self):
        """The mixin allows applications that set a flag or write an audit
        record instead of minting a grant, so a verified step-up with no grant
        must read as success, not error."""
        html = render_step_up_popup("https://app.example", grant=None, reason=None)

        self.assertIn("verified", html)
        self.assertNotIn("error", html)

    def test_the_script_carries_the_csp_nonce(self):
        """A strict Content-Security-Policy would block the script otherwise."""
        html = render_step_up_popup("https://app.example", grant="g", nonce="n-1")

        self.assertIn('<script nonce="n-1">', html)

    def test_the_nonce_cannot_break_out_of_its_attribute(self):
        """The nonce is HTML-escaped, so a quote cannot end the attribute."""
        html = render_step_up_popup(
            "https://app.example", grant="g", nonce='n"><script>x'
        )

        self.assertIn('<script nonce="n&quot;&gt;&lt;script&gt;x">', html)
        self.assertEqual(html.count("<script"), 1)

    def test_an_empty_grant_is_not_sent(self):
        """An empty string is no grant. The step-up is verified alone."""
        html = render_step_up_popup("https://app.example", grant="")

        self.assertIn('"verified": true', html)
        self.assertNotIn('"grant"', html)

    def test_a_wildcard_origin_renders_nothing(self):
        """A ``*`` target would send the grant to any page."""
        self.assertEqual(render_step_up_popup("*", grant="g-1"), "")

    def test_a_target_that_is_not_a_credential_free_http_url_renders_nothing(self):
        """postMessage throws for a target that a browser cannot parse,
        inside a popup where nobody sees it. A URL with credentials or port 0
        names no origin to post to."""
        for origin in (
            "app.example",
            "https://app example",
            "https://user@app.example",
            "https://app.example:0",
            "https://[app",
            "https://[v1.x]",
            "http://[fe80::1%25eth0]",
            "https://1.2.3.256",
            "javascript://app.example",
            "null",
            None,
            42,
        ):
            with self.subTest(origin=origin):
                self.assertEqual(render_step_up_popup(origin, grant="g-1"), "")

    def test_the_result_goes_to_the_origin_of_the_url(self):
        """As a browser reads a postMessage target, so a deployment that set
        a URL with a path or a trailing slash keeps working."""
        for origin, expected in (
            ("https://app.example", "https://app.example"),
            ("https://app.example/", "https://app.example"),
            (" https://app.example/path?x=1#y ", "https://app.example"),
            ("http://localhost:3000", "http://localhost:3000"),
            ("http://[::1]:8000/", "http://[::1]:8000"),
            ("https://1.2.3.4:8443", "https://1.2.3.4:8443"),
        ):
            with self.subTest(origin=origin):
                html = render_step_up_popup(origin, grant="g-1")

                self.assertIn(f'"g-1"}}, "{expected}");', html)

    def test_an_international_host_renders(self):
        """A browser converts the name to ASCII, so it is a valid target."""
        self.assertTrue(render_step_up_popup("https://bücher.example", grant="g-1"))

    def test_an_unset_origin_renders_nothing(self):
        """postMessage(data, "") throws inside a popup, where nobody sees it.
        Empty lets the caller refuse loudly instead."""
        self.assertEqual(render_step_up_popup("", grant="g-1"), "")

    def test_it_cannot_be_broken_out_of(self):
        """The payload is a JavaScript value, and an unescaped </script> in it
        would end the block early."""
        html = render_step_up_popup("https://app.example", reason="</script>x")

        self.assertNotIn("</script>x", html)
        self.assertEqual(html.count("</script>"), 1)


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


def _with_redirect_uri(uri):
    return {"kc": {**KEYCLOAK, "STEP_UP": {**KEYCLOAK["STEP_UP"], "REDIRECT_URI": uri}}}


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestStepUpConfig(TestCase):
    """Tests for function step_up_config"""

    def test_it_returns_the_server_step_up_block(self):
        """The block is returned as configured."""
        self.assertEqual(step_up_config("kc"), KEYCLOAK["STEP_UP"])

    def test_a_server_without_step_up_gives_an_empty_block(self):
        """Callers read keys from the result without checking for None."""
        self.assertEqual(step_up_config("login-only"), {})
        self.assertEqual(step_up_config("unknown"), {})

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": {"STEP_UP": None}})
    def test_a_none_block_gives_an_empty_block(self):
        """``STEP_UP: None`` means no step-up, as a missing block does."""
        self.assertEqual(step_up_config("kc"), {})


class TestStepUpRedirectUri(TestCase):
    """Tests for function step_up_redirect_uri"""

    @override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
    def test_it_returns_the_step_up_callback_not_the_login_one(self):
        """The login callback cannot redeem a step-up state."""
        uri = step_up_redirect_uri("kc")

        self.assertEqual(uri, KEYCLOAK["STEP_UP"]["REDIRECT_URI"])
        self.assertNotEqual(uri, KEYCLOAK["REDIRECT_URI"])

    def test_a_missing_or_unusable_uri_gives_none(self):
        """None makes build_step_up_url refuse before the user is sent away."""
        for uri in (None, "", "   ", True, ["https://app.example/cb"]):
            with (
                self.subTest(uri=uri),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=_with_redirect_uri(uri)),
            ):
                self.assertIsNone(step_up_redirect_uri("kc"))


class TestParseLevels(TestCase):
    """Tests for function parse_levels"""

    def test_a_list_keeps_its_order_and_ints_become_text(self):
        """Providers send levels back as text, so ``2`` must compare as "2"."""
        self.assertEqual(parse_levels(["gold", 2]), ("gold", "2"))

    def test_a_set_is_sorted(self):
        """Every process then sends ``acr_values`` in the same order."""
        self.assertEqual(parse_levels({"silver", "gold"}), ("gold", "silver"))

    def test_values_that_are_not_levels_raise(self):
        """Each problem raises, so the system check can name it."""
        for value in ("gold", 2, None, [], ["gold", ""], ["a b"], [True], [1.5]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_levels(value)


class TestSecondsSetting(TestCase):
    """Tests for function seconds_setting"""

    def test_an_unset_value_gives_the_default(self):
        """Missing, None and ``""`` all mean the default."""
        for config in ({}, {"T": None}, {"T": ""}):
            with self.subTest(config=config):
                self.assertEqual(seconds_setting(config, "T", 300), 300)

    def test_ints_and_digit_text_are_read_as_seconds(self):
        """Settings that come from the environment are text."""
        self.assertEqual(seconds_setting({"T": 60}, "T", 300), 60)
        self.assertEqual(seconds_setting({"T": "60"}, "T", 300), 60)

    def test_a_bad_value_gives_none_not_the_default(self):
        """None lets the system check report a value that is set but wrong."""
        for value in (0, -1, "1.5", True, 86401, " 60"):
            with self.subTest(value=value):
                self.assertIsNone(seconds_setting({"T": value}, "T", 300))

    def test_the_minimum_can_allow_zero(self):
        """``MAX_AGE`` is 0 by default."""
        self.assertEqual(seconds_setting({"T": 0}, "T", 300, minimum=0), 0)


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestVerifyEmailVerified(TestCase):
    """For an app that builds its own callback and calls this itself."""

    ADDRESS = "ana@example.org"

    def test_a_verified_email_claim_that_matched_is_accepted(self):
        """The common case: the provider vouches for the address."""
        claims = {"email": self.ADDRESS, "email_verified": True}

        self.assertEqual(
            verify_email_verified("kc", claims, self.ADDRESS, {}), (True, "")
        )

    def test_an_unverified_or_unstated_email_is_refused(self):
        """Without the claim, the token does not prove the user holds it."""
        for claims in (
            {"email": self.ADDRESS, "email_verified": False},
            {"email": self.ADDRESS},
        ):
            with self.subTest(claims=claims):
                self.assertEqual(
                    verify_email_verified("kc", claims, self.ADDRESS, {}),
                    (False, "email_unverified"),
                )

    def test_a_match_in_the_emails_list_is_refused(self):
        """``email_verified`` covers only the ``email`` claim."""
        claims = {
            "email": "other@example.org",
            "emails": [self.ADDRESS],
            "email_verified": True,
        }

        self.assertEqual(
            verify_email_verified("kc", claims, self.ADDRESS, {}),
            (False, "email_unverified"),
        )

    def test_a_flag_for_a_padded_email_claim_is_refused(self):
        """Login does not trim the address, so a padded ``email`` claim is
        another address. Its flag does not vouch for the user's address."""
        claims = {
            "email": " Ana@Example.org ",
            "emails": [self.ADDRESS],
            "email_verified": True,
        }
        config = {"SUBJECT_CLAIM": "emails"}

        self.assertEqual(verify_subject(claims, self.ADDRESS, config), (True, ""))
        self.assertEqual(
            verify_email_verified("kc", claims, self.ADDRESS, config),
            (False, "email_unverified"),
        )

    def test_a_binding_to_another_claim_is_not_checked(self):
        """``email_verified`` says nothing about ``preferred_username``."""
        config = {"SUBJECT_CLAIM": "preferred_username"}

        self.assertEqual(verify_email_verified("kc", {}, "ana", config), (True, ""))

    def test_turning_the_check_off_applies_the_login_settings(self):
        """The server's login settings require nothing here, so an
        unverified address passes."""
        config = {"REQUIRE_VERIFIED_EMAIL": False}
        claims = {"email": self.ADDRESS, "email_verified": False}

        self.assertEqual(
            verify_email_verified("kc", claims, self.ADDRESS, config), (True, "")
        )


_OPTED_OUT = {"REQUIRE_VERIFIED_EMAIL": False}
_BY_EMAILS_OPTED_OUT = {"SUBJECT_CLAIM": "emails", "REQUIRE_VERIFIED_EMAIL": False}
_SERVER_CHECKS = (
    {"CHECK_EMAIL_VERIFIED": True},
    {"REQUIRE_VERIFIED_EMAIL": True},
)


class TestEmailOptOutWithServerChecks(TestCase):
    """With the step-up opt-out, the server settings apply. email_verified
    covers only the email claim, so it cannot vouch for an address that
    matched through the emails list."""

    VICTIM = "ana@example.org"

    def _verify(self, server, claims, config):
        servers = {"kc": {**KEYCLOAK, **server}}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            return verify_email_verified("kc", claims, self.VICTIM, config)

    def test_a_flag_for_another_address_is_refused(self):
        """The token marks something verified and lists the user's address.
        The flag vouches for no address that matched."""
        claims = {"emails": ["mallory@a.example", self.VICTIM], "email_verified": True}
        for config in (_OPTED_OUT, _BY_EMAILS_OPTED_OUT):
            for server in _SERVER_CHECKS:
                with self.subTest(config=config, server=server):
                    self.assertEqual(
                        verify_subject(claims, self.VICTIM, config), (True, "")
                    )
                    self.assertEqual(
                        self._verify(server, claims, config),
                        (False, "email_unverified"),
                    )

    def test_a_flag_for_another_email_claim_is_refused(self):
        """The token marks its own email claim verified and lists the user's
        address in emails. An emails binding matches the user, but the flag
        vouches for the other address. The email binding does not match the
        user, and the flag still does not vouch for the user's address."""
        claims = {
            "email": "mallory@evil.example",
            "email_verified": True,
            "emails": [self.VICTIM],
        }
        for config, subject in (
            (_BY_EMAILS_OPTED_OUT, (True, "")),
            (_OPTED_OUT, (False, "subject_mismatch")),
        ):
            for server in _SERVER_CHECKS:
                with self.subTest(config=config, server=server):
                    self.assertEqual(
                        verify_subject(claims, self.VICTIM, config), subject
                    )
                    self.assertEqual(
                        self._verify(server, claims, config),
                        (False, "email_unverified"),
                    )

    def test_a_flag_for_the_email_claim_that_matched_is_accepted(self):
        """The flag covers the email claim, and that claim is the address
        that matched."""
        claims = {
            "email": self.VICTIM,
            "emails": ["old@example.org", self.VICTIM],
            "email_verified": True,
        }
        for config in (_OPTED_OUT, _BY_EMAILS_OPTED_OUT):
            for server in _SERVER_CHECKS:
                with self.subTest(config=config, server=server):
                    self.assertEqual(self._verify(server, claims, config), (True, ""))

    def test_a_token_with_no_flag_keeps_the_server_rules(self):
        """Azure AD B2C sends only emails and no flag. REQUIRE_VERIFIED_EMAIL
        refuses it, CHECK_EMAIL_VERIFIED alone and the defaults pass it."""
        claims = {"emails": ["mallory@a.example", self.VICTIM]}
        for config in (_OPTED_OUT, _BY_EMAILS_OPTED_OUT):
            for server, expected in (
                ({"REQUIRE_VERIFIED_EMAIL": True}, (False, "email_unverified")),
                ({"CHECK_EMAIL_VERIFIED": True}, (True, "")),
                ({}, (True, "")),
            ):
                with self.subTest(config=config, server=server):
                    self.assertEqual(self._verify(server, claims, config), expected)

    def test_with_the_server_checks_off_nothing_is_refused(self):
        """The opt-out with the server defaults checks no address. The
        oidc.W006 system check warns about it."""
        claims = {"emails": ["mallory@a.example", self.VICTIM], "email_verified": True}
        for config in (_OPTED_OUT, _BY_EMAILS_OPTED_OUT):
            with self.subTest(config=config):
                self.assertEqual(self._verify({}, claims, config), (True, ""))


class TestClaimMappedOntoTheEmailField(TestCase):
    """Login applies the server's email settings to each claim that it reads
    into the email field. Step-up must apply them in the same way."""

    ADDRESS = "ana@example.org"
    MAPPING = {"MAP_CLAIM_TO_MODEL": {"mail": "email"}}

    def _verify(self, server, claims, config):
        servers = {"kc": {**KEYCLOAK, **server}}
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=servers,
            OPENID_CONNECT_VIEWSET_CONFIG=self.MAPPING,
        ):
            self.assertEqual(subject_binding(config), ("mail", "email"))
            return verify_email_verified("kc", claims, self.ADDRESS, config)

    def test_an_unverified_address_is_refused_where_login_refuses_it(self):
        """With or without the step-up opt-out, which covers only the email
        and emails claims."""
        claims = {"mail": self.ADDRESS, "email_verified": False}
        for config in ({}, {"REQUIRE_VERIFIED_EMAIL": False}):
            for server in _SERVER_CHECKS:
                with self.subTest(config=config, server=server):
                    self.assertEqual(
                        self._verify(server, claims, config),
                        (False, "email_unverified"),
                    )

    def test_a_missing_flag_follows_the_server_settings(self):
        """REQUIRE_VERIFIED_EMAIL refuses it. CHECK_EMAIL_VERIFIED alone
        passes it, as login does."""
        claims = {"mail": self.ADDRESS}
        for server, expected in (
            ({"REQUIRE_VERIFIED_EMAIL": True}, (False, "email_unverified")),
            ({"CHECK_EMAIL_VERIFIED": True}, (True, "")),
        ):
            with self.subTest(server=server):
                self.assertEqual(self._verify(server, claims, {}), expected)

    def test_a_verified_flag_or_no_server_check_passes(self):
        """As login passes them."""
        for server, verified in (({"REQUIRE_VERIFIED_EMAIL": True}, True), ({}, False)):
            claims = {"mail": self.ADDRESS, "email_verified": verified}
            with self.subTest(server=server):
                self.assertEqual(self._verify(server, claims, {}), (True, ""))

    def test_a_binding_to_another_field_ignores_the_server_settings(self):
        """Login applies them only to the email field."""
        servers = {"kc": {**KEYCLOAK, "REQUIRE_VERIFIED_EMAIL": True}}
        config = {"SUBJECT_CLAIM": "preferred_username"}
        claims = {"preferred_username": "ana", "email_verified": False}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(
                verify_email_verified("kc", claims, "ana", config), (True, "")
            )


class TestPublicNames(unittest.TestCase):
    """README.md says that only the names it documents are public."""

    def test_each_exported_name_is_in_the_readme(self):
        """A name in ``__all__`` that the README does not document would be
        public in one place and not in the other."""
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertIn("build_step_up_url", stepup.__all__)

        for name in stepup.__all__:
            with self.subTest(name=name):
                self.assertRegex(readme, rf"\b{re.escape(name)}\b")
