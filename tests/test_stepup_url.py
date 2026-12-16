"""Tests for module oidc.stepup: the step-up URL and request"""

import base64
import enum
import hashlib
import json
from types import MappingProxyType
from unittest.mock import patch
from urllib.parse import parse_qs, quote, urlparse

from django.core.cache import cache
from django.test import TestCase
from django.test.utils import override_settings

from oidc.stepup import (
    CacheWriteFailed,
    _step_up_state_key,
    build_step_up_url,
    step_up_state_auth_server,
    verify_assurance,
)
from oidc.utils import add_to_cache
from tests.error_reports import escaped_frames, reported_locals
from tests.stepup_fixtures import (
    KEYCLOAK,
    SERVERS,
    _redeem_with,
    _with_redirect_uri,
    flow_nonce,
    next_second,
)


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestBuildStepUpUrl(TestCase):
    """Tests for function build_step_up_url"""

    def setUp(self):
        cache.clear()

    def test_the_state_is_not_in_its_cache_key(self):
        """Cache keys reach logs that values do not, such as Redis MONITOR
        and slow query logs, so the key holds a hash of the state."""
        with patch("oidc.stepup.add_to_cache", wraps=add_to_cache) as store:
            url, state = build_step_up_url("kc")

        key = store.call_args.args[0]
        self.assertEqual(parse_qs(urlparse(url).query)["state"], [state])
        self.assertNotIn(state, key)
        self.assertEqual(key, _step_up_state_key(state))
        self.assertIsNotNone(cache.get(key))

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

    def test_a_jwks_endpoint_that_is_not_an_http_url_is_refused(self):
        """The callback verifies the ID token with keys from this URL, so
        the user would prove a factor for a flow that cannot complete."""
        without = {k: v for k, v in KEYCLOAK.items() if k != "JWKS_ENDPOINT"}
        for case, server in (
            ("missing", without),
            ("relative", {**KEYCLOAK, "JWKS_ENDPOINT": "/certs"}),
            ("no scheme", {**KEYCLOAK, "JWKS_ENDPOINT": "kc.example/certs"}),
            ("ftp", {**KEYCLOAK, "JWKS_ENDPOINT": "ftp://kc.example/certs"}),
        ):
            with (
                self.subTest(case),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": server}),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "JWKS_ENDPOINT"):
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
        for setting in ("AUTHORIZATION_ENDPOINT", "TOKEN_ENDPOINT", "JWKS_ENDPOINT"):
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
                "TOKEN_ENDPOINT": "https://10.0.0.5:8080/realms/r/token",
                "JWKS_ENDPOINT": "https://kc.example:8443/realms/r/certs",
            }
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            url, state = build_step_up_url("kc")

        self.assertIsNotNone(cache.get(_step_up_state_key(state)))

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
            "https://app .example/stepup/callback",
            "https://user:pass@app.example/stepup/callback",
            " https://app.example/stepup/callback",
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

    def test_a_callback_with_a_port_and_a_path_is_sent(self):
        """The counterpart of the test above. The provider gets the callback
        as it is configured."""
        uri = "https://app.example:8443/app/stepup/callback"
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=_with_redirect_uri(uri)):
            url, _ = build_step_up_url("kc")

        self.assertEqual(parse_qs(urlparse(url).query)["redirect_uri"], [uri])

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
        """With the same words as ``step_up_problems``, not an AttributeError."""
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

    def test_unusable_endpoint_claims_are_refused(self):
        """A value that is not a JSON object cannot be merged. Replaced, it
        would drop a claim that the subject check needs, and the step-up
        would fail after the user proves a factor."""
        for value in (
            "not json",
            "[1]",
            '{"id_token": "x"}',
            # Python reads these, but they are not JSON, so a provider can
            # refuse the request or drop the claims with auth_time.
            '{"id_token": {"x": NaN}}',
            '{"id_token": {"x": -Infinity}}',
            # Valid JSON, but too large for a float, so Python reads inf.
            '{"id_token": {"x": 1e999}}',
        ):
            endpoint = f"{KEYCLOAK['AUTHORIZATION_ENDPOINT']}?claims={quote(value)}"
            with (
                self.subTest(value=value),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS={
                        "kc": {**KEYCLOAK, "AUTHORIZATION_ENDPOINT": endpoint}
                    }
                ),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "claims"):
                    build_step_up_url("kc")

                store.assert_not_called()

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

    def test_an_empty_or_null_prompt_sends_no_prompt(self):
        """A blank ``PROMPT`` means no prompt, as ``None`` does. An empty
        ``prompt=`` parameter is not valid for the provider."""
        for prompt in ("", None):
            step_up = {**KEYCLOAK["STEP_UP"], "PROMPT": prompt}
            servers = {"kc": {**KEYCLOAK, "STEP_UP": step_up}}
            with (
                self.subTest(prompt=prompt),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                url, _ = build_step_up_url("kc")

                self.assertNotIn("prompt=", urlparse(url).query)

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

    def test_an_enum_level_is_asked_for_by_its_value(self):
        """str() gives "Level.GOLD" for a member of an enum that mixes in
        str. The provider must get "gold", which the member equals."""

        class Level(str, enum.Enum):
            GOLD = "gold"

        block = {**KEYCLOAK["STEP_UP"], "SATISFIED_BY": [Level.GOLD]}
        servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            url, state = build_step_up_url("kc")
            fresh = {"acr": "gold", "auth_time": next_second()}
            claims, _, reason = _redeem_with(fresh, "kc", state)

        self.assertEqual(parse_qs(urlparse(url).query)["acr_values"], ["gold"])
        self.assertIsNone(reason)
        self.assertEqual(verify_assurance(claims, block), (True, ""))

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

    def test_an_unset_max_age_sends_zero(self):
        """With no MAX_AGE, or with None or ``""``, the builder sends
        ``max_age=0``. The provider then prompts for a factor again."""
        block = {
            key: value for key, value in KEYCLOAK["STEP_UP"].items() if key != "MAX_AGE"
        }
        for label, step_up in (
            ("no key", block),
            ("None", {**block, "MAX_AGE": None}),
            ("empty", {**block, "MAX_AGE": ""}),
        ):
            servers = {"kc": {**KEYCLOAK, "STEP_UP": step_up}}
            with (
                self.subTest(max_age=label),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                url, _ = build_step_up_url("kc")

                self.assertEqual(parse_qs(urlparse(url).query)["max_age"], ["0"])

    def test_a_max_age_that_is_not_valid_is_refused(self):
        """System checks may not have run. A bad value must not lose the
        forced prompt, and the user must not prove a factor for a flow that
        the settings break. A valid value is sent, as the test above
        shows."""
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
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "MAX_AGE"):
                    build_step_up_url("kc")

                store.assert_not_called()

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
        url, state = build_step_up_url("kc")
        query = parse_qs(urlparse(url).query)
        verifier = cache.get(_step_up_state_key(state))["code_verifier"]
        digest = hashlib.sha256(verifier.encode("ascii")).digest()

        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(
            query["code_challenge"],
            [base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")],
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

    def test_a_pkce_verifier_length_the_client_cannot_read_is_a_value_error(self):
        """The client converts the length with int(), which raises TypeError
        for None. A start view that catches the documented ValueError would
        then answer with a server error. An omitted length gives the
        default."""
        for length in (None, [], "abc"):
            server = {**KEYCLOAK, "PKCE_CODE_VERIFIER_LENGTH": length}
            with (
                self.subTest(length=length),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": server}),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "PKCE_CODE_VERIFIER_LENGTH"):
                    build_step_up_url("kc")

                store.assert_not_called()
        self.assertNotIn("PKCE_CODE_VERIFIER_LENGTH", KEYCLOAK)
        with override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": KEYCLOAK}):
            _, state = build_step_up_url("kc")

        self.assertEqual(len(cache.get(_step_up_state_key(state))["code_verifier"]), 64)

    def test_the_state_carries_the_callers_context(self):
        """The provider returns to a URL, not to the control the user
        clicked, so intent has to survive the round trip."""
        _, state = build_step_up_url("kc", context={"audience": "reveal-key"})

        claims, context, reason = _redeem_with({"acr": "gold"}, "kc", state)

        self.assertIsNone(reason)
        self.assertEqual(context["audience"], "reveal-key")

    def test_a_context_that_is_not_a_mapping_is_refused(self):
        """The callback reads the context with ``.get``. Only ``None`` and an
        empty mapping are stored as ``{}``. An empty list or ``0`` is a
        caller error, as a full one is."""
        for context in (["audience"], "reveal-key", 7, ("a", "b"), [], "", 0, False):
            with (
                self.subTest(context=context),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "context"):
                    build_step_up_url("kc", context=context)

                store.assert_not_called()
        for context in (None, {}):
            with self.subTest(context=context):
                _, state = build_step_up_url("kc", context=context)

                self.assertEqual(cache.get(_step_up_state_key(state))["context"], {})

    def test_a_context_that_cannot_be_pickled_is_refused(self):
        """The cache pickles the state. The error must name the context,
        not a cache that cannot store it, and must not show its values."""
        secret = "binding-6b1f"
        for context in (
            {"binding": secret, "hook": lambda: None},
            MappingProxyType({"binding": secret}),
        ):
            with (
                self.subTest(context=type(context).__name__),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                with self.assertRaisesMessage(ValueError, "context") as raised:
                    build_step_up_url("kc", context=context)

                store.assert_not_called()
                self.assertNotIn(secret, str(raised.exception))
                self.assertIsNone(raised.exception.__cause__)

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

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "AUTHORIZATION_ENDPOINT": (
                    "https://b2c.example/authorize?p=B2C_1+mfa&bare&x=%FF&"
                ),
            }
        }
    )
    def test_the_endpoint_query_stays_as_written(self):
        """As at login. A decode and a new encode would change ``+``, a bare
        name and a byte that is not UTF-8."""
        url, _ = build_step_up_url("kc")

        self.assertTrue(
            url.startswith("https://b2c.example/authorize?p=B2C_1+mfa&bare&x=%FF&"),
            url,
        )
        self.assertNotIn("&&", url)
        self.assertEqual(parse_qs(urlparse(url).query)["client_id"], ["app"])

    def test_an_encoded_claims_name_in_the_endpoint_is_merged_once(self):
        """``cl%61ims`` is ``claims``. Step-up merges it into its own
        ``claims``, so the provider gets one ``claims`` parameter."""
        claims = quote(json.dumps({"id_token": {"tfp": {"essential": True}}}))
        endpoint = f"{KEYCLOAK['AUTHORIZATION_ENDPOINT']}?cl%61ims={claims}"
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS={
                "kc": {**KEYCLOAK, "AUTHORIZATION_ENDPOINT": endpoint}
            }
        ):
            url, _ = build_step_up_url("kc")

        self.assertNotIn("cl%61ims", url)
        self.assertEqual(len(parse_qs(urlparse(url).query)["claims"]), 1)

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
