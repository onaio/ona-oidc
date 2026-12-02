"""Tests for the public step-up helpers that apps call on their own"""

from django.test import TestCase
from django.test.utils import override_settings

from oidc.stepup import (
    parse_levels,
    seconds_setting,
    step_up_config,
    step_up_redirect_uri,
    verify_email_verified,
)
from tests.test_stepup import KEYCLOAK, SERVERS


def _with_redirect_uri(uri):
    return {"kc": {**KEYCLOAK, "STEP_UP": {**KEYCLOAK["STEP_UP"], "REDIRECT_URI": uri}}}


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestStepUpConfig(TestCase):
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
