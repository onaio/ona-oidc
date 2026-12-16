"""Tests for module oidc.stepup_subject"""

import enum
import uuid
from contextlib import nullcontext

from django.test import TestCase
from django.test.utils import override_settings

from oidc.stepup_subject import (
    _is_the_email_claim,
    subject_binding,
    verify_email_verified,
    verify_subject,
)
from tests.stepup_fixtures import KEYCLOAK, SERVERS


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

    def test_no_address_on_either_side_is_not_the_email_claim(self):
        """Two missing addresses are not the same address."""
        self.assertTrue(_is_the_email_claim({"email": "a@b.example"}, "A@b.example"))
        self.assertFalse(_is_the_email_claim({}, None))

    def test_a_blank_subject_names_nobody(self):
        """A token value or a stored value of only spaces matches nothing,
        not even the same spaces."""
        config = {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "username"}
        self.assertEqual(
            verify_subject({"sub": "ana"}, "ana", config), (True, "")
        )
        for token, stored in (("  ", "  "), ("  ", "ana"), ("ana", "  ")):
            with self.subTest(token=token, stored=stored):
                satisfied, _reason = verify_subject({"sub": token}, stored, config)

                self.assertFalse(satisfied)

    def test_an_int_too_long_for_text_names_nobody(self):
        """Python refuses to turn an int of more than 4300 digits into text.
        Such an expected subject is a refusal, not a 500."""
        config = {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "username"}
        self.assertEqual(
            verify_subject({"sub": "1"}, 10**5000, config),
            (False, "subject_unverifiable"),
        )

    def test_a_token_without_the_subject_claim_is_unverifiable(self):
        """A missing claim is not a mismatch with another user."""
        config = {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "username"}
        with self.assertLogs("oidc", "WARNING"):
            result = verify_subject({}, "ana", config)

        self.assertEqual(result, (False, "subject_unverifiable"))

    def test_somebody_else_is_logged_with_the_claim_name(self):
        """The log names the claim, so an operator can see which binding
        refused. It does not show the value of the claim."""
        with self.assertLogs("oidc.stepup_subject", "WARNING") as logs:
            verify_subject(
                {"email": "bo@example.org"}, "ana@example.org", KEYCLOAK["STEP_UP"]
            )

        self.assertEqual(
            logs.output,
            [
                "WARNING:oidc.stepup_subject:step-up: token subject is not the "
                "signed-in user ('email' claim)"
            ],
        )

    def test_a_matching_subject_satisfies_whatever_the_casing(self):
        """Providers are inconsistent about email casing, and a capital
        letter is not a different person."""
        satisfied, _ = verify_subject(
            {"email": "ANA@Example.ORG"}, "ana@example.org", KEYCLOAK["STEP_UP"]
        )

        self.assertTrue(satisfied)

    def test_only_ascii_letters_match_in_any_case(self):
        """Python lowers the Kelvin sign U+212A to ``k``, but login's
        ``email__iexact`` on PostgreSQL does not. So ``\u212aate@x.org``
        names another account than ``kate@x.org``, in each direction. A
        letter that is not ASCII must match exactly."""
        kelvin = "\u212aate@x.org"
        self.assertEqual(kelvin.lower(), "kate@x.org")
        self.assertEqual(
            verify_subject({"email": "KATE@X.org"}, "kate@x.org", {}), (True, "")
        )
        for claim, expected in (
            (kelvin, "kate@x.org"),
            ("kate@x.org", kelvin),
            ("\u00c9va@x.org", "\u00e9va@x.org"),
        ):
            with self.subTest(claim=ascii(claim), expected=ascii(expected)):
                self.assertEqual(
                    verify_subject({"email": claim}, expected, {}),
                    (False, "subject_mismatch"),
                )

    def test_a_subject_setting_that_is_not_text_never_matches(self):
        """The settings can change after a flow starts. The token holds the
        user's address, so a fallback to the default binding would match
        it. ``None`` and ``""`` still mean unset."""
        claims = {"email": "ana@example.org"}
        for config in (
            {"SUBJECT_CLAIM": ["email"]},
            {"SUBJECT_CLAIM": 7},
            {"SUBJECT_CLAIM": False},
            {"SUBJECT_FIELD": ["email"]},
            {"SUBJECT_CLAIM": "email", "SUBJECT_FIELD": b"email"},
        ):
            with self.subTest(config=config):
                self.assertEqual(subject_binding(config), (None, None))
                self.assertEqual(
                    verify_subject(claims, "ana@example.org", config),
                    (False, "subject_unverifiable"),
                )
        for config in ({"SUBJECT_CLAIM": None}, {"SUBJECT_CLAIM": ""}, None):
            with self.subTest(config=config):
                self.assertEqual(subject_binding(config), ("email", "email"))
                self.assertEqual(
                    verify_subject(claims, "ana@example.org", config), (True, "")
                )

    def test_an_opaque_subject_must_match_exactly(self):
        """Some providers treat ``sub`` and Entra's ``oid`` as
        case-sensitive. Two subjects that differ only by case can be two
        accounts. That holds when the subject is read into the email field
        too."""
        for claim in ("sub", "oid"):
            for config in (
                {"SUBJECT_CLAIM": claim},
                {"SUBJECT_CLAIM": claim, "SUBJECT_FIELD": "email"},
            ):
                with self.subTest(config=config):
                    self.assertEqual(
                        verify_subject({claim: "AbC123"}, "abc123", config),
                        (False, "subject_mismatch"),
                    )
                    self.assertEqual(
                        verify_subject({claim: "AbC123"}, "AbC123", config),
                        (True, ""),
                    )

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"upn": "email"}}
    )
    def test_an_address_read_into_the_email_field_matches_in_any_case(self):
        """Login finds the account with ``email__iexact``, so an Entra
        ``upn`` mapped onto the email field can differ in case from the
        stored address. Exact, every step-up of that user fails after the
        factor."""
        for config in (
            {"SUBJECT_CLAIM": "upn"},
            {"SUBJECT_CLAIM": "preferred_username", "SUBJECT_FIELD": "email"},
        ):
            claim = config["SUBJECT_CLAIM"]
            with self.subTest(config=config):
                self.assertEqual(subject_binding(config), (claim, "email"))
                self.assertEqual(
                    verify_subject(
                        {claim: "ana@example.org"}, "Ana@Example.ORG", config
                    ),
                    (True, ""),
                )
                self.assertEqual(
                    verify_subject(
                        {claim: "bo@example.org"}, "Ana@Example.ORG", config
                    ),
                    (False, "subject_mismatch"),
                )

    def test_only_the_email_field_matches_in_any_case(self):
        """Login looks up only the ``email`` field without regard to case,
        whatever the user model names in ``EMAIL_FIELD``. So another field,
        such as ``mail``, matches exactly."""
        claims = {"upn": "ana@example.org"}
        self.assertEqual(
            verify_subject(claims, "Ana@Example.org", {"SUBJECT_CLAIM": "upn"}),
            (False, "subject_mismatch"),
        )
        self.assertEqual(
            verify_subject(
                claims,
                "Ana@Example.org",
                {"SUBJECT_CLAIM": "upn", "SUBJECT_FIELD": "email"},
            ),
            (True, ""),
        )
        self.assertEqual(
            verify_subject(
                claims,
                "Ana@Example.org",
                {"SUBJECT_CLAIM": "upn", "SUBJECT_FIELD": "mail"},
            ),
            (False, "subject_mismatch"),
        )

    def test_a_uuid_field_matches_only_the_canonical_text(self):
        """A UUIDField user attribute is a UUID object. The claim must be its
        canonical text: lower case, with hyphens. Another spelling that
        ``uuid.UUID`` reads is a different claim value, so it does not
        match."""
        user_id = uuid.UUID("0f8fad5b-d9cb-469f-a165-70867728950e")
        canonical = "0f8fad5b-d9cb-469f-a165-70867728950e"
        config = {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "id"}
        self.assertEqual(str(user_id), canonical)
        self.assertEqual(
            verify_subject({"sub": canonical}, user_id, config), (True, "")
        )
        for sub in (
            canonical.upper(),
            f"{{{canonical}}}",
            f"urn:uuid:{canonical}",
            user_id.hex,
        ):
            with self.subTest(sub=sub):
                # The same UUID, so only the text comparison refuses it.
                self.assertEqual(uuid.UUID(sub), user_id)
                self.assertEqual(
                    verify_subject({"sub": sub}, user_id, config),
                    (False, "subject_mismatch"),
                )
        self.assertEqual(
            verify_subject({"sub": str(uuid.uuid4())}, user_id, config),
            (False, "subject_mismatch"),
        )

    def test_a_stored_text_that_looks_like_a_uuid_matches_exactly(self):
        """Only a UUID object gets the UUID rule. A text field holds an
        opaque identifier, so its case must match too."""
        stored = "0F8FAD5B-D9CB-469F-A165-70867728950E"
        config = {"SUBJECT_CLAIM": "sub", "SUBJECT_FIELD": "external_id"}
        self.assertEqual(verify_subject({"sub": stored}, stored, config), (True, ""))
        self.assertEqual(
            verify_subject({"sub": stored.lower()}, stored, config),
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

    def test_an_enum_value_matches_its_value(self):
        """str() gives "Address.ANA" for a member of an enum that mixes in
        str, though the member equals the address. Another address still
        does not match."""

        class Address(str, enum.Enum):
            ANA = "Ana@Example.org"

        claims = {"email": "ana@example.org"}

        self.assertEqual(verify_subject(claims, Address.ANA, {}), (True, ""))
        self.assertEqual(
            verify_subject({"email": "bo@example.org"}, Address.ANA, {})[1],
            "subject_mismatch",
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


class TestSubjectBinding(TestCase):
    """Step-up must identify people the same way login does."""

    def test_it_defaults_to_the_email_login_resolves_accounts_by(self):
        """Not the username: the default USER_UNIQUE_FILTER_FIELDS starts with
        it, but login never looks a user up by it."""
        self.assertEqual(subject_binding({}), ("email", "email"))

    def test_it_is_public_in_oidc_stepup(self):
        """The README documents ``oidc.stepup.subject_binding`` for apps that
        gate a change to the bound field."""
        import oidc.stepup

        self.assertIs(oidc.stepup.subject_binding, subject_binding)
        self.assertIn("subject_binding", oidc.stepup.__all__)
        self.assertEqual(
            oidc.stepup.subject_binding({"SUBJECT_CLAIM": "sub"}), ("sub", "sub")
        )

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
        OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"email": "work_email"}}
    )
    def test_emails_is_read_when_email_maps_to_another_field(self):
        """Login puts ``email`` in ``work_email`` here, so it looks the
        account up with the unmapped ``emails`` list."""
        claims = {"email": "other@x.org", "emails": ["a@x.org"]}

        self.assertEqual(subject_binding({}), ("emails", "email"))
        self.assertTrue(verify_subject(claims, "a@x.org", {})[0])
        self.assertFalse(verify_subject(claims, "other@x.org", {})[0])

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={
            "MAP_CLAIM_TO_MODEL": {"email": "work_email", "emails": "addresses"}
        }
    )
    def test_email_stays_when_email_and_emails_both_map_elsewhere(self):
        """No claim reaches the email field. The binding names the field."""
        self.assertEqual(subject_binding({}), ("email", "email"))

    @override_settings(
        OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"emails": "email"}}
    )
    def test_emails_alone_is_read_when_only_it_maps_to_the_field(self):
        """Step-up follows the mapping. Login cannot use it: it puts the list
        in the email field, then drops it because it is not a string. Login
        reads an unmapped emails list instead."""
        self.assertEqual(subject_binding({}), ("emails", "email"))

    def test_a_claim_map_that_is_not_a_dict_leaves_an_inferred_binding_unresolved(
        self,
    ):
        """A flow can start with a valid map and end with a malformed one.
        A fallback binding could then accept a token that the first binding
        refuses. It must not raise in the callback after the state is spent.
        oidc.E003 and build_step_up_url refuse such a map."""
        for viewset_config in (
            ["MAP_CLAIM_TO_MODEL"],
            {"MAP_CLAIM_TO_MODEL": [["upn", "email"]]},
        ):
            with (
                self.subTest(viewset_config=viewset_config),
                override_settings(OPENID_CONNECT_VIEWSET_CONFIG=viewset_config),
            ):
                self.assertEqual(subject_binding({}), (None, None))
                self.assertEqual(
                    subject_binding({"SUBJECT_CLAIM": "upn"}), (None, None)
                )
                self.assertEqual(
                    subject_binding({"SUBJECT_FIELD": "email"}), (None, None)
                )
                self.assertFalse(verify_subject({"email": "a@x.org"}, "a@x.org", {})[0])
                self.assertEqual(
                    subject_binding({"SUBJECT_CLAIM": "oid", "SUBJECT_FIELD": "email"}),
                    ("oid", "email"),
                )

    def test_verify_subject_reads_the_defaulted_claim(self):
        """With no settings, the email claim names the user."""
        claims = {"email": "ana@example.org", "preferred_username": "bo"}

        self.assertTrue(verify_subject(claims, "ana@example.org", {})[0])
        self.assertFalse(verify_subject(claims, "bo", {})[0])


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

    def test_the_refusal_log_names_the_auth_server(self):
        """An operator with more than one step-up server can then find the
        server that refused."""
        claims = {"email": self.ADDRESS, "email_verified": False}

        with self.assertLogs("oidc.stepup_subject", "WARNING") as logs:
            verify_email_verified("kc", claims, self.ADDRESS, {})

        self.assertEqual(len(logs.output), 1, logs.output)
        self.assertIn("'kc'", logs.output[0])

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

    def test_a_flag_for_an_email_claim_with_a_kelvin_sign_is_refused(self):
        """Only ASCII letters fold, as in the subject check. The flag covers
        ``\u212aate@x.org``, which is not the user's ``kate@x.org``. An
        address that differs only in the case of ASCII letters passes."""
        for address, expected in (
            ("KATE@x.org", (True, "")),
            ("\u212aate@x.org", (False, "email_unverified")),
        ):
            claims = {"email": address, "email_verified": True}
            with self.subTest(address=ascii(address)):
                self.assertEqual(
                    verify_email_verified("kc", claims, "kate@x.org", {}), expected
                )

    def test_no_config_is_the_empty_config(self):
        """As for ``verify_subject``. The default binding is ``email``, so
        the default check applies."""
        for claims, expected in (
            ({"email": self.ADDRESS, "email_verified": True}, (True, "")),
            (
                {"email": self.ADDRESS, "email_verified": False},
                (False, "email_unverified"),
            ),
        ):
            with self.subTest(claims=claims):
                self.assertEqual(
                    verify_email_verified("kc", claims, self.ADDRESS, None), expected
                )
                self.assertEqual(
                    verify_email_verified("kc", claims, self.ADDRESS), expected
                )

    def test_another_claim_read_into_the_email_field_needs_a_verified_email(self):
        """``email_verified`` covers only the ``email`` claim. So an address
        in ``upn`` is trusted only when it is that verified ``email``. The
        server's login settings do not turn this off."""
        other = "eve@example.org"
        cases = (
            (
                {"upn": self.ADDRESS, "email": self.ADDRESS, "email_verified": True},
                True,
            ),
            (
                {"upn": self.ADDRESS, "email": self.ADDRESS, "email_verified": False},
                False,
            ),
            ({"upn": self.ADDRESS, "email": self.ADDRESS}, False),
            ({"upn": self.ADDRESS, "email": other, "email_verified": True}, False),
            ({"upn": self.ADDRESS, "email_verified": True}, False),
        )
        for step_up in ({}, {"REQUIRE_VERIFIED_EMAIL": True}):
            config = {"SUBJECT_CLAIM": "upn", "SUBJECT_FIELD": "email", **step_up}
            for claims, passes in cases:
                with self.subTest(config=config, claims=claims):
                    expected = (True, "") if passes else (False, "email_unverified")
                    with (
                        self.assertLogs("oidc.stepup_subject", "WARNING")
                        if not passes
                        else nullcontext()
                    ):
                        result = verify_email_verified(
                            "kc", claims, self.ADDRESS, config
                        )

                    self.assertEqual(result, expected)

    def test_the_opt_out_applies_the_login_settings_to_another_claim(self):
        """With the opt-out and the default login settings, nothing checks
        the address."""
        config = {
            "SUBJECT_CLAIM": "upn",
            "SUBJECT_FIELD": "email",
            "REQUIRE_VERIFIED_EMAIL": False,
        }
        claims = {"upn": self.ADDRESS, "email_verified": False}

        self.assertEqual(
            verify_email_verified("kc", claims, self.ADDRESS, config), (True, "")
        )

    def test_the_opt_out_refuses_a_flag_for_another_address(self):
        """With the opt-out and ``CHECK_EMAIL_VERIFIED``, an ``email_verified``
        flag that covers another address does not verify ``upn``."""
        servers = {"kc": {**KEYCLOAK, "CHECK_EMAIL_VERIFIED": True}}
        config = {
            "SUBJECT_CLAIM": "upn",
            "SUBJECT_FIELD": "email",
            "REQUIRE_VERIFIED_EMAIL": False,
        }
        claims = {
            "upn": self.ADDRESS,
            "email": "bo@example.org",
            "email_verified": True,
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            with self.assertLogs("oidc", "WARNING"):
                result = verify_email_verified("kc", claims, self.ADDRESS, config)

        self.assertEqual(result, (False, "email_unverified"))

    def test_the_opt_out_accepts_a_flag_for_the_same_address(self):
        """With the opt-out and ``CHECK_EMAIL_VERIFIED``, a verified ``email``
        that is the ``upn`` address passes."""
        servers = {"kc": {**KEYCLOAK, "CHECK_EMAIL_VERIFIED": True}}
        config = {
            "SUBJECT_CLAIM": "upn",
            "SUBJECT_FIELD": "email",
            "REQUIRE_VERIFIED_EMAIL": False,
        }
        claims = {"upn": self.ADDRESS, "email": self.ADDRESS, "email_verified": True}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            result = verify_email_verified("kc", claims, self.ADDRESS, config)

        self.assertEqual(result, (True, ""))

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

    def test_server_settings_the_client_cannot_read_are_a_refusal(self):
        """Not an error after the state is spent. A claim mapped onto the
        email field and the opt-out read the server settings through a
        client. With good settings both pass. The default check needs no
        client, so it still answers."""
        claims = {"email": self.ADDRESS, "email_verified": True, "upn": self.ADDRESS}
        configs = (
            {
                "SUBJECT_CLAIM": "upn",
                "SUBJECT_FIELD": "email",
                "REQUIRE_VERIFIED_EMAIL": False,
            },
            {"REQUIRE_VERIFIED_EMAIL": False},
        )
        for config in configs:
            with self.subTest(config=config):
                self.assertEqual(
                    verify_email_verified("kc", claims, self.ADDRESS, config),
                    (True, ""),
                )
        servers = {"kc": {**KEYCLOAK, "NONCE_CACHE_TIMEOUT": None}}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            for config in configs:
                with (
                    self.subTest(config=config, server="broken"),
                    self.assertLogs("oidc.stepup_subject", "ERROR"),
                ):
                    self.assertEqual(
                        verify_email_verified("kc", claims, self.ADDRESS, config),
                        (False, "client_unconfigured"),
                    )
            self.assertEqual(
                verify_email_verified("kc", claims, self.ADDRESS, {}), (True, "")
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
    into the email field. With the step-up opt-out, step-up applies them in
    the same way. Without it, step-up needs a verified ``email`` claim."""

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
        """With the opt-out, REQUIRE_VERIFIED_EMAIL refuses it.
        CHECK_EMAIL_VERIFIED alone passes it, as login does."""
        claims = {"mail": self.ADDRESS}
        for server, expected in (
            ({"REQUIRE_VERIFIED_EMAIL": True}, (False, "email_unverified")),
            ({"CHECK_EMAIL_VERIFIED": True}, (True, "")),
        ):
            with self.subTest(server=server):
                self.assertEqual(self._verify(server, claims, _OPTED_OUT), expected)

    def test_a_verified_flag_or_no_server_check_passes(self):
        """With the opt-out, as login passes them. The flag must cover the
        address that matched, so the ``email`` claim must be that address."""
        for server, claims in (
            (
                {"REQUIRE_VERIFIED_EMAIL": True},
                {"mail": self.ADDRESS, "email": self.ADDRESS, "email_verified": True},
            ),
            ({}, {"mail": self.ADDRESS, "email_verified": False}),
        ):
            with self.subTest(server=server):
                self.assertEqual(self._verify(server, claims, _OPTED_OUT), (True, ""))

    def test_a_custom_email_field_ignores_the_server_settings(self):
        """Login applies the server settings only to the ``email`` field,
        whatever the user model names in ``EMAIL_FIELD``. Step-up does the
        same, so it does not refuse a user that login accepts."""
        servers = {"kc": {**KEYCLOAK, "REQUIRE_VERIFIED_EMAIL": True}}
        claims = {"upn": self.ADDRESS, "email_verified": False}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(
                verify_email_verified(
                    "kc",
                    claims,
                    self.ADDRESS,
                    {"SUBJECT_CLAIM": "upn", "SUBJECT_FIELD": "email"},
                ),
                (False, "email_unverified"),
            )
            self.assertEqual(
                verify_email_verified(
                    "kc",
                    claims,
                    self.ADDRESS,
                    {"SUBJECT_CLAIM": "upn", "SUBJECT_FIELD": "mail"},
                ),
                (True, ""),
            )

    def test_a_binding_to_another_field_ignores_the_server_settings(self):
        """Login applies them only to the email field."""
        servers = {"kc": {**KEYCLOAK, "REQUIRE_VERIFIED_EMAIL": True}}
        config = {"SUBJECT_CLAIM": "preferred_username"}
        claims = {"preferred_username": "ana", "email_verified": False}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(
                verify_email_verified("kc", claims, "ana", config), (True, "")
            )
