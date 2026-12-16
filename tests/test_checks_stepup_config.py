"""Tests for module oidc.checks: step-up configuration errors"""

from django.core.checks import Tags, run_checks
from django.test import TestCase, override_settings
from django.urls import resolve

import oidc.checks as oidc_checks
from oidc.checks import (
    check_step_up_accepts_no_auth_time,
    check_step_up_configuration,
    check_step_up_demands_fresh_authentication,
)
from tests.check_fixtures import _with_step_up
from tests.stepup_fixtures import KEYCLOAK, SERVERS


def _login_and_step_up(login_uri, step_up_uri):
    """One server whose login and step-up callbacks are the given URIs."""
    return {
        "kc": {
            **KEYCLOAK,
            "REDIRECT_URI": login_uri,
            "STEP_UP": {**KEYCLOAK["STEP_UP"], "REDIRECT_URI": step_up_uri},
        }
    }


#: One bad setting in each row, with the setting that its error must name.
#: For some rows the words also hold the rule that refuses the setting.
MISCONFIGURED = {
    "a STEP_UP that is not a dict": (
        "STEP_UP",
        {"kc": {**KEYCLOAK, "STEP_UP": True}},
    ),
    "no REDIRECT_URI": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI=None),
    ),
    "a bool REDIRECT_URI": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI=True),
    ),
    "a padded REDIRECT_URI": (
        "STEP_UP['REDIRECT_URI'] must have no space or hidden character",
        _with_step_up(REDIRECT_URI="https://app.example/stepup/callback\n"),
    ),
    "an unparsable REDIRECT_URI": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="https://[app/cb"),
    ),
    "the login REDIRECT_URI with its default port": (
        "STEP_UP['REDIRECT_URI']",
        {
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
    ),
    "the login REDIRECT_URI with no path": (
        "STEP_UP['REDIRECT_URI'] must not go to the login callback",
        _login_and_step_up("https://app.example", "https://app.example/"),
    ),
    "the login REDIRECT_URI with spaces around it": (
        "STEP_UP['REDIRECT_URI'] must not go to the login callback",
        _login_and_step_up(
            " https://app.example/auth/done ", "https://app.example/auth/done"
        ),
    ),
    "a path below the login callback": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="https://app.example/oidc/kc/callback/step-up"),
    ),
    "the login callback with a query": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="https://app.example/oidc/kc/callback?step_up=1"),
    ),
    "another server's login callback": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="https://app.example/oidc/azure/callback"),
    ),
    "a blank REDIRECT_URI": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="  "),
    ),
    "no TOKEN_ENDPOINT": (
        "TOKEN_ENDPOINT",
        {
            "kc": {
                **{k: v for k, v in KEYCLOAK.items() if k != "TOKEN_ENDPOINT"},
                "STEP_UP": KEYCLOAK["STEP_UP"],
            }
        },
    ),
    "a TOKEN_ENDPOINT with no scheme": (
        "TOKEN_ENDPOINT",
        {"kc": {**_with_step_up()["kc"], "TOKEN_ENDPOINT": "kc.example/token"}},
    ),
    "a relative TOKEN_ENDPOINT": (
        "TOKEN_ENDPOINT",
        {"kc": {**_with_step_up()["kc"], "TOKEN_ENDPOINT": "/token"}},
    ),
    "no AUTHORIZATION_ENDPOINT": (
        "AUTHORIZATION_ENDPOINT",
        {
            "kc": {
                **{k: v for k, v in KEYCLOAK.items() if k != "AUTHORIZATION_ENDPOINT"},
                "STEP_UP": KEYCLOAK["STEP_UP"],
            }
        },
    ),
    "a relative AUTHORIZATION_ENDPOINT": (
        "AUTHORIZATION_ENDPOINT",
        {
            "kc": {
                **_with_step_up()["kc"],
                "AUTHORIZATION_ENDPOINT": "/authorize",
            }
        },
    ),
    "an AUTHORIZATION_ENDPOINT with no scheme": (
        "AUTHORIZATION_ENDPOINT",
        {
            "kc": {
                **_with_step_up()["kc"],
                "AUTHORIZATION_ENDPOINT": "kc.example/auth",
            }
        },
    ),
    "a padded AUTHORIZATION_ENDPOINT": (
        "AUTHORIZATION_ENDPOINT",
        {
            "kc": {
                **_with_step_up()["kc"],
                "AUTHORIZATION_ENDPOINT": "https://kc.example/auth ",
            }
        },
    ),
    "an AUTHORIZATION_ENDPOINT with credentials": (
        "AUTHORIZATION_ENDPOINT",
        {
            "kc": {
                **_with_step_up()["kc"],
                "AUTHORIZATION_ENDPOINT": "https://user:pass@kc.example/auth",
            }
        },
    ),
    "an AUTHORIZATION_ENDPOINT with a space in the host": (
        "AUTHORIZATION_ENDPOINT",
        {
            "kc": {
                **_with_step_up()["kc"],
                "AUTHORIZATION_ENDPOINT": "https://k c.example/auth",
            }
        },
    ),
    "a TOKEN_ENDPOINT with credentials": (
        "TOKEN_ENDPOINT",
        {
            "kc": {
                **_with_step_up()["kc"],
                "TOKEN_ENDPOINT": "https://user:pass@kc.example/token",
            }
        },
    ),
    "a REDIRECT_URI with a fragment": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="https://app.example/stepup/callback#done"),
    ),
    "a REDIRECT_URI with an empty fragment": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="https://app.example/stepup/callback#"),
    ),
    "a relative REDIRECT_URI": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="/stepup/callback"),
    ),
    "a REDIRECT_URI with another scheme": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="javascript://app.example/stepup/callback"),
    ),
    "the login REDIRECT_URI": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI=KEYCLOAK["REDIRECT_URI"]),
    ),
    "the login REDIRECT_URI spelled differently": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="HTTPS://App.Example/oidc/kc/callback"),
    ),
    "no CLAIM": ("STEP_UP['CLAIM']", _with_step_up(CLAIM="")),
    "a list CLAIM": ("STEP_UP['CLAIM']", _with_step_up(CLAIM=["acr"])),
    "a list SUBJECT_CLAIM": (
        "STEP_UP['SUBJECT_CLAIM']",
        _with_step_up(SUBJECT_CLAIM=["email"]),
    ),
    "a list SUBJECT_FIELD": (
        "STEP_UP['SUBJECT_FIELD']",
        _with_step_up(SUBJECT_FIELD=["email"]),
    ),
    "a padded CLAIM": ("STEP_UP['CLAIM']", _with_step_up(CLAIM="acr ")),
    "a blank SUBJECT_CLAIM": (
        "STEP_UP['SUBJECT_CLAIM']",
        _with_step_up(SUBJECT_CLAIM="  "),
    ),
    "a bool PROMPT": ("STEP_UP['PROMPT']", _with_step_up(PROMPT=True)),
    "a padded PROMPT": ("STEP_UP['PROMPT']", _with_step_up(PROMPT=" login")),
    "a PROMPT of none": ("STEP_UP['PROMPT']", _with_step_up(PROMPT="none")),
    "a PROMPT that includes none": (
        "STEP_UP['PROMPT']",
        _with_step_up(PROMPT="login none"),
    ),
    "no SATISFIED_BY": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY=[]),
    ),
    "a string SATISFIED_BY": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY="gold"),
    ),
    "an int SATISFIED_BY": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY=2),
    ),
    "a generator SATISFIED_BY": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY=(level for level in ["gold"])),
    ),
    "a dict SATISFIED_BY": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY={"gold": True}),
    ),
    "a SATISFIED_BY nothing can match": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY=[None, True, 2.0]),
    ),
    "a blank SATISFIED_BY level": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY=[""]),
    ),
    "a SATISFIED_BY level with a space": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY=["gold silver"]),
    ),
    "a SATISFIED_BY with one invalid level": (
        "STEP_UP['SATISFIED_BY']",
        _with_step_up(SATISFIED_BY=["gold", None]),
    ),
    "a MAX_AUTH_AGE_SECONDS that is not a number": (
        "STEP_UP['MAX_AUTH_AGE_SECONDS']",
        _with_step_up(MAX_AUTH_AGE_SECONDS="5 min"),
    ),
    "a MAX_AUTH_AGE_SECONDS over a day": (
        "STEP_UP['MAX_AUTH_AGE_SECONDS']",
        _with_step_up(MAX_AUTH_AGE_SECONDS=10**12),
    ),
    "a percent-encoded login callback": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="https://app.example/oidc/k%63/callback"),
    ),
    "a path that the login route also matches": (
        "STEP_UP['REDIRECT_URI']",
        _with_step_up(REDIRECT_URI="https://app.example/oidc/kc/callbackfoo"),
    ),
    "a zero MAX_AUTH_AGE_SECONDS": (
        "STEP_UP['MAX_AUTH_AGE_SECONDS']",
        _with_step_up(MAX_AUTH_AGE_SECONDS=0),
    ),
    "a bool MAX_AUTH_AGE_SECONDS": (
        "STEP_UP['MAX_AUTH_AGE_SECONDS']",
        _with_step_up(MAX_AUTH_AGE_SECONDS=True),
    ),
    "a MAX_AGE that is not a number": (
        "STEP_UP['MAX_AGE']",
        _with_step_up(MAX_AGE="zero"),
    ),
    "a MAX_AGE over a day": (
        "STEP_UP['MAX_AGE']",
        _with_step_up(MAX_AGE=10**5),
    ),
    "a false MAX_AGE": ("STEP_UP['MAX_AGE']", _with_step_up(MAX_AGE=False)),
    "a negative MAX_AGE": ("STEP_UP['MAX_AGE']", _with_step_up(MAX_AGE=-1)),
    "a null REQUIRE_AUTH_TIME": (
        "STEP_UP['REQUIRE_AUTH_TIME']",
        _with_step_up(REQUIRE_AUTH_TIME=None),
    ),
    "a text REQUIRE_AUTH_TIME": (
        "STEP_UP['REQUIRE_AUTH_TIME']",
        _with_step_up(REQUIRE_AUTH_TIME="false"),
    ),
    "a null REQUIRE_VERIFIED_EMAIL": (
        "STEP_UP['REQUIRE_VERIFIED_EMAIL']",
        _with_step_up(REQUIRE_VERIFIED_EMAIL=None),
    ),
    "an AUTH_TIME_SKEW_SECONDS that is not a number": (
        "STEP_UP['AUTH_TIME_SKEW_SECONDS']",
        _with_step_up(AUTH_TIME_SKEW_SECONDS="5s"),
    ),
    "an AUTH_TIME_SKEW_SECONDS as long as the age limit": (
        "STEP_UP['AUTH_TIME_SKEW_SECONDS']",
        _with_step_up(AUTH_TIME_SKEW_SECONDS=300, MAX_AUTH_AGE_SECONDS=300),
    ),
    "a negative AUTH_TIME_SKEW_SECONDS": (
        "STEP_UP['AUTH_TIME_SKEW_SECONDS']",
        _with_step_up(AUTH_TIME_SKEW_SECONDS=-1),
    ),
    "a bool AUTH_TIME_SKEW_SECONDS": (
        "STEP_UP['AUTH_TIME_SKEW_SECONDS']",
        _with_step_up(AUTH_TIME_SKEW_SECONDS=True),
    ),
    "a zero STATE_TTL_SECONDS": (
        "STEP_UP['STATE_TTL_SECONDS']",
        _with_step_up(STATE_TTL_SECONDS=0),
    ),
    "a STATE_TTL_SECONDS over a day": (
        "STEP_UP['STATE_TTL_SECONDS']",
        _with_step_up(STATE_TTL_SECONDS=86401),
    ),
    "a STATE_TTL_SECONDS that is not a number": (
        "STEP_UP['STATE_TTL_SECONDS']",
        _with_step_up(STATE_TTL_SECONDS="5 min"),
    ),
    "a bool STATE_TTL_SECONDS": (
        "STEP_UP['STATE_TTL_SECONDS']",
        _with_step_up(STATE_TTL_SECONDS=True),
    ),
}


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
        factor. An unset origin is not checked: a view can set its own. A
        value that is set but is not text, such as a list or 1, is an
        error."""
        for origin, refused in (
            ("https://app.example", False),
            ("http://localhost:3000/path", False),
            ("", False),
            (None, False),
            ("*", True),
            ("app.example", True),
            ("javascript:alert(1)", True),
            (["https://app.example"], True),
            (1, True),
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
        behind another. The error names the setting that each row breaks,
        and some rows also give the words of the rule that refuses it."""
        for case, (setting, servers) in MISCONFIGURED.items():
            with (
                self.subTest(case),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                errors = check_step_up_configuration()

                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn(setting, errors[0].msg)

    def test_endpoints_with_a_port_and_a_path_are_accepted(self):
        """The counterpart of the endpoint cases in the test above."""
        servers = {
            "kc": {
                **_with_step_up()["kc"],
                "AUTHORIZATION_ENDPOINT": "https://kc.example:8443/realms/r/auth",
                "TOKEN_ENDPOINT": "https://10.0.0.5:8080/realms/r/token",
                "JWKS_ENDPOINT": "https://kc.example:8443/realms/r/certs",
            }
        }
        with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
            self.assertEqual(check_step_up_configuration(), [])

    def test_a_callback_with_a_bad_host_or_credentials_is_an_error(self):
        """The rules for the endpoints apply to the callback too. A host with
        a space is not a host, and a user name or password in the callback
        goes to the provider and into logs. A port and a path are part of a
        valid callback."""
        good = KEYCLOAK["STEP_UP"]["REDIRECT_URI"]
        for uri in (
            good.replace("app.example", "app .example"),
            good.replace("https://", "https://user:pass@"),
            good.replace("https://", "https://user@"),
            f" {good}",
            f"{good} ",
        ):
            with (
                self.subTest(uri=uri),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=_with_step_up(REDIRECT_URI=uri)
                ),
            ):
                errors = check_step_up_configuration()

                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn("REDIRECT_URI", errors[0].msg)
        accepted = "https://app.example:8443/app/stepup/callback"
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=_with_step_up(REDIRECT_URI=accepted)
        ):
            self.assertEqual(check_step_up_configuration(), [])

    def test_a_host_with_a_trailing_dot_is_an_error(self):
        """``kc.example.`` and ``kc.example`` are one host to DNS, but not to
        a browser origin or to the exact ``iss`` comparison. Each URL that
        step-up reads gets the rule."""
        for setting in (
            "AUTHORIZATION_ENDPOINT",
            "TOKEN_ENDPOINT",
            "JWKS_ENDPOINT",
            "ISSUER",
        ):
            dotted = KEYCLOAK[setting].replace("kc.example", "kc.example.")
            servers = {"kc": {**KEYCLOAK, setting: dotted}}
            with (
                self.subTest(setting=setting),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                errors = check_step_up_configuration()

                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn(setting, errors[0].msg)
        for uri in (
            "https://app.example./stepup/callback",
            "http://127.0.0.1./stepup/callback",
        ):
            with (
                self.subTest(uri=uri),
                override_settings(
                    OPENID_CONNECT_AUTH_SERVERS=_with_step_up(REDIRECT_URI=uri)
                ),
            ):
                errors = check_step_up_configuration()

                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn("REDIRECT_URI", errors[0].msg)
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=SERVERS,
            STEP_UP_POPUP_ORIGIN="https://app.example.",
        ):
            errors = check_step_up_configuration()

            self.assertEqual([e.id for e in errors], ["oidc.E003"])
            self.assertIn("STEP_UP_POPUP_ORIGIN", errors[0].msg)

    def test_a_claim_name_in_any_case_is_accepted_as_written(self):
        """OpenID Connect compares claim names exactly, so step-up reads the
        claim that the setting names. A provider can send a claim whose name
        is not in lower case."""
        for key, value in (
            ("CLAIM", "ACR"),
            ("CLAIM", "amr"),
            ("CLAIM", "Custom_Level"),
            ("SUBJECT_CLAIM", "Email"),
            ("SUBJECT_CLAIM", "sub"),
            ("SUBJECT_CLAIM", "EmployeeId"),
        ):
            servers = _with_step_up(**{key: value})
            with (
                self.subTest(key=key, value=value),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=servers),
            ):
                self.assertEqual(check_step_up_configuration(), [])

    def test_a_jwks_endpoint_that_is_not_an_http_url_is_an_error(self):
        """The callback verifies the ID token with keys from this URL, so it
        would fail after the user proves a factor. Only a server with a
        STEP_UP block is checked."""
        good = KEYCLOAK["JWKS_ENDPOINT"]
        self.assertTrue(good.startswith("https://"))
        without = {k: v for k, v in KEYCLOAK.items() if k != "JWKS_ENDPOINT"}
        for case, server in (
            ("no JWKS_ENDPOINT", without),
            ("a relative JWKS_ENDPOINT", {**KEYCLOAK, "JWKS_ENDPOINT": "/certs"}),
            ("no scheme", {**KEYCLOAK, "JWKS_ENDPOINT": "kc.example/certs"}),
            ("a padded JWKS_ENDPOINT", {**KEYCLOAK, "JWKS_ENDPOINT": f"{good} "}),
        ):
            with (
                self.subTest(case),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": server}),
            ):
                errors = check_step_up_configuration()

                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn("JWKS_ENDPOINT", errors[0].msg)
        login_only = {**without, "JWKS_ENDPOINT": "/certs", "STEP_UP": {}}
        with override_settings(OPENID_CONNECT_AUTH_SERVERS={"login": login_only}):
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
            ("64", False),
            (" 64", True),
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

    def test_an_explicit_null_pkce_verifier_length_is_an_error(self):
        """The client cannot convert None or a list to an int, so the URL
        builder refuses them. The check names the setting for both."""
        for length in (None, []):
            server = {**KEYCLOAK, "PKCE_CODE_VERIFIER_LENGTH": length}
            with (
                self.subTest(length=length),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": server}),
            ):
                errors = check_step_up_configuration()

                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn("PKCE_CODE_VERIFIER_LENGTH", errors[0].msg)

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
        MAX_AGE of None (sent as 0), a STATE_TTL_SECONDS of None (the
        default), a blank PROMPT (which sends no prompt parameter) and a
        PROMPT of two values all work when a step-up runs, so refusing them
        at startup would be wrong."""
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
            OPENID_CONNECT_AUTH_SERVERS=_with_step_up(STATE_TTL_SECONDS=None)
        ):
            self.assertEqual(check_step_up_configuration(), [])
        with override_settings(
            OPENID_CONNECT_AUTH_SERVERS=_with_step_up(PROMPT="login consent")
        ):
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

    def test_no_check_raises_for_a_step_up_that_is_not_a_dict(self):
        """Each check, not only the two above. oidc.E003 reports the block."""
        checks = [
            value
            for name, value in vars(oidc_checks).items()
            if name.startswith("check_") and callable(value)
        ]
        self.assertGreater(len(checks), 10)
        for block in (True, 7, ["gold"], "gold"):
            servers = {"kc": {**KEYCLOAK, "STEP_UP": block}}
            with override_settings(OPENID_CONNECT_AUTH_SERVERS=servers):
                for check in checks:
                    with self.subTest(block=block, check=check.__name__):
                        self.assertIsInstance(check(None), list)


class TestCacheBackendCheck(TestCase):
    """Django imports CACHES['default']['BACKEND'] only at the first use of
    the cache. A bad path then fails each step-up, so oidc.E003 names it."""

    def test_a_backend_that_django_cannot_use_is_an_error(self):
        """A missing path, one that cannot be imported, and a class that is
        not a cache backend are each one oidc.E003 error."""
        for backend in (
            False,
            None,
            "",
            "no.such.module.Cache",
            "django.core.cache.backends.locmem.NoSuchCache",
            "django.utils.timezone.now",
            "builtins.dict",
        ):
            caches = {"default": {"BACKEND": backend}}
            with (
                self.subTest(backend=backend),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS, CACHES=caches),
            ):
                errors = check_step_up_configuration()

                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn("CACHES['default']['BACKEND']", errors[0].msg)
                # The other step-up checks read the backend too. None of
                # them may raise and hide this error.
                ids = [m.id for m in run_checks(tags=[Tags.security])]
                self.assertIn("oidc.E003", ids)

    def test_a_default_cache_that_is_not_a_mapping_is_an_error(self):
        """A CACHES or CACHES['default'] that is not a mapping is an
        oidc.E003 error, and no step-up check raises for it."""
        for caches in ({"default": "redis"}, {"default": None}, ["default"]):
            with (
                self.subTest(caches=caches),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS, CACHES=caches),
            ):
                errors = check_step_up_configuration()
                ids = [m.id for m in run_checks(tags=[Tags.security])]

                self.assertIn("oidc.E003", [e.id for e in errors])
                self.assertIn("CACHES['default']['BACKEND']", errors[-1].msg)
                self.assertIn("oidc.E003", ids)

    def test_a_cache_backend_class_is_accepted(self):
        """The positive half: a backend path and a subclass of one."""
        for backend in (
            "django.core.cache.backends.locmem.LocMemCache",
            "tests.caches.MemcachedKeyRulesCache",
        ):
            caches = {"default": {"BACKEND": backend}}
            with (
                self.subTest(backend=backend),
                override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS, CACHES=caches),
            ):
                self.assertEqual(check_step_up_configuration(), [])
