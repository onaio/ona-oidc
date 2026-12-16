"""Tests for module oidc.checks: step-up subject binding warnings"""

from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase, override_settings

from oidc.checks import (
    check_step_up_email_is_verified,
    check_step_up_subject_field_exists,
    check_step_up_subject_is_not_a_username,
    check_step_up_trusts_one_issuer,
)
from oidc.stepup_subject import subject_binding
from tests.check_fixtures import _with_step_up
from tests.stepup_fixtures import KEYCLOAK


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


class TestOddClaimMaps(TestCase):
    """oidc.E003 reports a claim map that is not a dict. A check that
    raises takes every other check down with it."""

    def test_a_claim_map_that_is_not_a_dict_does_not_crash_the_checks(self):
        """The binding then reads no map, so the warnings still run, and a
        missing field is still reported."""
        servers = _with_step_up(SUBJECT_FIELD="e_mail")
        for viewset_config in (
            ["MAP_CLAIM_TO_MODEL"],
            {"MAP_CLAIM_TO_MODEL": [["upn", "email"]]},
        ):
            with (
                self.subTest(viewset_config=viewset_config),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=servers,
                    OPENID_CONNECT_VIEWSET_CONFIG=viewset_config,
                ),
            ):
                ids = [w.id for w in check_step_up_subject_field_exists()]

                self.assertEqual(ids, ["oidc.W005"])
                self.assertEqual(check_step_up_subject_is_not_a_username(), [])
                self.assertEqual(check_step_up_email_is_verified(), [])

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=_with_step_up(SUBJECT_CLAIM="upn"),
        OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"upn": None}},
    )
    def test_a_field_that_is_not_text_is_left_to_the_error(self):
        """oidc.E003 reports it, so oidc.W005 does not report it again."""
        self.assertEqual(subject_binding({"SUBJECT_CLAIM": "upn"}), ("upn", None))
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

    def test_an_opt_out_for_another_claim_read_into_the_email_field_is_reported(
        self,
    ):
        """``upn`` read into the email field compares an address too. ``sub``
        and ``oid`` are opaque, so the check stays silent for them."""
        for claim, expected in (("upn", ["oidc.W006"]), ("oid", []), ("sub", [])):
            servers = _with_step_up(
                SUBJECT_CLAIM=claim, SUBJECT_FIELD="email", REQUIRE_VERIFIED_EMAIL=False
            )
            with (
                self.subTest(claim=claim),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                ids = [w.id for w in check_step_up_email_is_verified()]

                self.assertEqual(ids, expected)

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
        """OpenIDClient raises ImproperlyConfigured for it, so oidc.E003
        reports it and no step-up starts on that server."""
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


class TestOneIssuerCheck(TestCase):
    """A sub, oid or address is unique only within the issuer that set it."""

    def test_more_than_one_issuer_is_reported(self):
        """Each issuer in the list can assign the same value to another
        account."""
        issuers = ["https://a.example/v2.0", "https://b.example/v2.0"]
        servers = _with_step_up()
        servers = {
            name: {**server, "ISSUER": issuers} for name, server in servers.items()
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            [warning] = check_step_up_trusts_one_issuer()

        self.assertEqual(warning.id, "oidc.W013")
        self.assertIn("compare the token's iss", warning.hint)

    def test_separate_entries_with_different_issuers_are_reported(self):
        """The state binds the callback to one entry, but the default
        expected_subject reads only the local value."""
        [(name, server)] = _with_step_up().items()
        servers = {
            name: {**server, "ISSUER": "https://a.example/v2.0"},
            "tenant-b": {**server, "ISSUER": "https://b.example/v2.0"},
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            [warning] = check_step_up_trusts_one_issuer()

        self.assertEqual(warning.id, "oidc.W013")
        self.assertIn(name, warning.msg)
        self.assertIn("tenant-b", warning.msg)

    def test_a_tuple_of_two_issuers_is_reported(self):
        """As for a list."""
        servers = {
            name: {**server, "ISSUER": ("https://a.example", "https://b.example")}
            for name, server in _with_step_up().items()
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            [warning] = check_step_up_trusts_one_issuer()

        self.assertEqual(warning.id, "oidc.W013")

    def test_a_login_only_server_does_not_count(self):
        """Only servers with a STEP_UP block can complete a step-up."""
        [(name, server)] = _with_step_up().items()
        login_only = {k: v for k, v in server.items() if k != "STEP_UP"}
        servers = {
            name: {**server, "ISSUER": "https://a.example/v2.0"},
            "login": {**login_only, "ISSUER": "https://b.example/v2.0"},
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(check_step_up_trusts_one_issuer(), [])

    def test_a_step_up_server_with_no_issuer_is_left_to_e003(self):
        """oidc.E003 reports the missing ISSUER, so this check stays silent."""
        [(name, server)] = _with_step_up().items()
        no_issuer = {k: v for k, v in server.items() if k != "ISSUER"}
        servers = {
            name: no_issuer,
            "tenant-b": {**server, "ISSUER": "https://b.example/v2.0"},
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(check_step_up_trusts_one_issuer(), [])

    def test_one_issuer_is_silent(self):
        """Text, a list of one, or the same issuer twice."""
        one = "https://a.example/v2.0"
        for issuer in (one, [one], (one, one)):
            servers = {
                name: {**server, "ISSUER": issuer}
                for name, server in _with_step_up().items()
            }
            with (
                self.subTest(issuer=issuer),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_trusts_one_issuer(), [])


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
            {"SUBJECT_CLAIM": "mail", "SUBJECT_FIELD": "work_email"},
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
        """The provider assigns sub, and Microsoft Entra ID assigns oid.
        oidc.W006 covers email."""
        for overrides in (
            {},
            {"SUBJECT_CLAIM": None},
            {"SUBJECT_CLAIM": "emails"},
            {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "username"},
            {"SUBJECT_CLAIM": "oid", "SUBJECT_FIELD": "username"},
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
            ({"SUBJECT_CLAIM": "oid", "SUBJECT_FIELD": "email"}, []),
            ({"SUBJECT_CLAIM": "nickname", "SUBJECT_FIELD": "username"}, ["oidc.W007"]),
            ({"SUBJECT_CLAIM": "email"}, []),
            ({"SUBJECT_CLAIM": "emails"}, []),
        ):
            servers = _with_step_up(**overrides)
            with (
                self.subTest(overrides=overrides),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
                patch("oidc.checks.get_user_model", return_value=model),
            ):
                ids = [w.id for w in check_step_up_subject_is_not_a_username()]

                self.assertEqual(ids, expected)
