"""Tests for module oidc.stepup_settings"""

import enum
import json
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlparse

from django.core.cache import cache
from django.test import TestCase, override_settings

from oidc.checks import check_step_up_configuration
from oidc.stepup import _step_up_state_key, build_step_up_url
from oidc.stepup_settings import is_loopback_host, server_problems, step_up_problems
from oidc.stepup_subject import subject_binding
from tests.check_fixtures import _LOCMEM, _with_step_up
from tests.stepup_fixtures import KEYCLOAK


def _with_server(**overrides):
    """The step-up server with ``overrides`` on its login settings."""
    return {"kc": {**KEYCLOAK, **overrides}}


def _case(servers=None, **other):
    """``override_settings`` arguments for one row of the table below."""
    return {
        "OPENID_CONNECT_AUTH_SERVERS": servers or _with_step_up(),
        "CACHES": _LOCMEM,
        **other,
    }


_KC_AUTH = KEYCLOAK["AUTHORIZATION_ENDPOINT"]


def _asking_for(claims: dict) -> str:
    """The Keycloak authorization endpoint with ``claims`` in its query."""
    return f"{_KC_AUTH}?{urlencode({'claims': json.dumps(claims)})}"


class _Url(str, enum.Enum):
    """str() of a member gives "_Url.STEP_UP", and urlencode sends that."""

    STEP_UP = "https://app.example/stepup/callback"


_NO_REPLY = {
    "default": {
        "BACKEND": "django.core.cache.backends.memcached.PyMemcacheCache",
        "LOCATION": "127.0.0.1:11211",
        "OPTIONS": {"default_noreply": True},
    }
}

#: The words of a problem that ``OpenIDClient`` gives. Its messages do not
#: always name the setting, so the rows that it refuses name the client.
_CLIENT = "OpenIDClient cannot read the settings of this server"

#: One bad setting in each row, with the words that its problem must hold.
#: Each fails a step-up only after the user proves a factor at the
#: provider, or makes the callback raise.
BROKEN = {
    "no STEP_UP dict": ("STEP_UP", _case({"kc": {**KEYCLOAK, "STEP_UP": ["acr"]}})),
    "no TOKEN_ENDPOINT": ("TOKEN_ENDPOINT", _case(_with_server(TOKEN_ENDPOINT=None))),
    "a relative JWKS_ENDPOINT": (
        "JWKS_ENDPOINT",
        _case(_with_server(JWKS_ENDPOINT="/certs")),
    ),
    "a PKCE verifier that is too short": (
        "PKCE_CODE_VERIFIER_LENGTH",
        _case(_with_server(PKCE_CODE_VERIFIER_LENGTH=42)),
    ),
    "no ISSUER": ("ISSUER", _case(_with_server(ISSUER=None))),
    "a blank ISSUER": ("ISSUER", _case(_with_server(ISSUER="  "))),
    "a padded ISSUER": (
        "ISSUER",
        _case(_with_server(ISSUER="https://kc.example/realms/r ")),
    ),
    "an empty ISSUER list": ("ISSUER", _case(_with_server(ISSUER=[]))),
    "an ISSUER list with a blank entry": (
        "ISSUER",
        _case(_with_server(ISSUER=["https://login.example/t1/v2.0", ""])),
    ),
    "an ISSUER that is not text": ("ISSUER", _case(_with_server(ISSUER=True))),
    "a relative REDIRECT_URI": (
        "STEP_UP['REDIRECT_URI']",
        _case(_with_step_up(REDIRECT_URI="/stepup/cb")),
    ),
    "no CLAIM": ("STEP_UP['CLAIM']", _case(_with_step_up(CLAIM=""))),
    "a CLAIM of None": ("STEP_UP['CLAIM']", _case(_with_step_up(CLAIM=None))),
    "a negative MAX_AUTH_AGE_SECONDS": (
        "STEP_UP['MAX_AUTH_AGE_SECONDS']",
        _case(_with_step_up(MAX_AUTH_AGE_SECONDS=-1)),
    ),
    "a negative STATE_TTL_SECONDS": (
        "STEP_UP['STATE_TTL_SECONDS']",
        _case(_with_step_up(STATE_TTL_SECONDS=-1)),
    ),
    "a zero REQUIRE_AUTH_TIME": (
        "STEP_UP['REQUIRE_AUTH_TIME']",
        _case(_with_step_up(REQUIRE_AUTH_TIME=0)),
    ),
    "an empty REQUIRE_AUTH_TIME": (
        "STEP_UP['REQUIRE_AUTH_TIME']",
        _case(_with_step_up(REQUIRE_AUTH_TIME="")),
    ),
    "a blank SUBJECT_CLAIM": (
        "STEP_UP['SUBJECT_CLAIM']",
        _case(_with_step_up(SUBJECT_CLAIM="  ")),
    ),
    "a blank SUBJECT_FIELD": (
        "STEP_UP['SUBJECT_FIELD']",
        _case(_with_step_up(SUBJECT_FIELD="  ")),
    ),
    "a PROMPT of none": ("STEP_UP['PROMPT']", _case(_with_step_up(PROMPT="none"))),
    "no SATISFIED_BY": (
        "STEP_UP['SATISFIED_BY']",
        _case(_with_step_up(SATISFIED_BY=[])),
    ),
    "a zero STATE_TTL_SECONDS": (
        "STEP_UP['STATE_TTL_SECONDS']",
        _case(_with_step_up(STATE_TTL_SECONDS=0)),
    ),
    "a text REQUIRE_AUTH_TIME": (
        "STEP_UP['REQUIRE_AUTH_TIME']",
        _case(_with_step_up(REQUIRE_AUTH_TIME="False")),
    ),
    "a text REQUIRE_VERIFIED_EMAIL": (
        "STEP_UP['REQUIRE_VERIFIED_EMAIL']",
        _case(_with_step_up(REQUIRE_VERIFIED_EMAIL="False")),
    ),
    "a MAX_AUTH_AGE_SECONDS that is not a number": (
        "STEP_UP['MAX_AUTH_AGE_SECONDS']",
        _case(_with_step_up(MAX_AUTH_AGE_SECONDS="5 min")),
    ),
    "a MAX_AGE over a day": ("STEP_UP['MAX_AGE']", _case(_with_step_up(MAX_AGE=10**5))),
    "a negative MAX_AGE": ("STEP_UP['MAX_AGE']", _case(_with_step_up(MAX_AGE=-1))),
    "an AUTH_TIME_SKEW_SECONDS that is not a number": (
        "STEP_UP['AUTH_TIME_SKEW_SECONDS']",
        _case(_with_step_up(AUTH_TIME_SKEW_SECONDS="5s")),
    ),
    "an AUTH_TIME_SKEW_SECONDS as long as the age limit": (
        "STEP_UP['AUTH_TIME_SKEW_SECONDS']",
        _case(_with_step_up(AUTH_TIME_SKEW_SECONDS=300, MAX_AUTH_AGE_SECONDS=300)),
    ),
    "a cache that stores nothing": (
        "CACHES['default']",
        _case(
            CACHES={
                "default": {"BACKEND": "django.core.cache.backends.dummy.DummyCache"}
            }
        ),
    ),
    "a cache that does not wait for replies": (
        "CACHES['default']",
        _case(CACHES=_NO_REPLY),
    ),
    "a popup origin that is not an origin": (
        "STEP_UP_POPUP_ORIGIN",
        _case(STEP_UP_POPUP_ORIGIN="*"),
    ),
    "a padded popup origin": (
        "STEP_UP_POPUP_ORIGIN",
        _case(STEP_UP_POPUP_ORIGIN="https://app.example "),
    ),
    "a REDIRECT_URI with a tab": (
        "STEP_UP['REDIRECT_URI'] must have no space or hidden character",
        _case(_with_step_up(REDIRECT_URI="https://app.example/step\tup/callback")),
    ),
    "a TOKEN_ENDPOINT with a space in its path": (
        "TOKEN_ENDPOINT",
        _case(_with_server(TOKEN_ENDPOINT="https://kc.example/realms/r/to ken")),
    ),
    "a JWKS_ENDPOINT with a NUL": (
        "JWKS_ENDPOINT",
        _case(_with_server(JWKS_ENDPOINT="https://kc.example/realms/r/certs\x00")),
    ),
    "an AUTHORIZATION_ENDPOINT with a line break in its query": (
        "AUTHORIZATION_ENDPOINT",
        _case(_with_server(AUTHORIZATION_ENDPOINT="https://kc.example/auth?p=a\nb")),
    ),
    "a grant TTL over a day": ("STEP_UP_GRANT_TTL", _case(STEP_UP_GRANT_TTL=10**6)),
    "a viewset config that is not a dict": (
        "OPENID_CONNECT_VIEWSET_CONFIG",
        _case(OPENID_CONNECT_VIEWSET_CONFIG=["MAP_CLAIM_TO_MODEL"]),
    ),
    "a claim map that is not a dict": (
        "OPENID_CONNECT_VIEWSET_CONFIG['MAP_CLAIM_TO_MODEL']",
        _case(OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": [["upn", "email"]]}),
    ),
    "a subject claim mapped onto a blank field": (
        "MAP_CLAIM_TO_MODEL",
        _case(
            _with_step_up(SUBJECT_CLAIM="upn"),
            OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"upn": ""}},
        ),
    ),
    "a subject claim mapped onto a field that is not text": (
        "MAP_CLAIM_TO_MODEL",
        _case(
            _with_step_up(SUBJECT_CLAIM="upn"),
            OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"upn": None}},
        ),
    ),
    "a subject field mapped from a padded claim": (
        "MAP_CLAIM_TO_MODEL",
        _case(
            _with_step_up(SUBJECT_CLAIM=None, SUBJECT_FIELD="email"),
            OPENID_CONNECT_VIEWSET_CONFIG={"MAP_CLAIM_TO_MODEL": {"upn ": "email"}},
        ),
    ),
    "a NONCE_CACHE_TIMEOUT of None": (
        _CLIENT,
        _case(_with_server(NONCE_CACHE_TIMEOUT=None)),
    ),
    "a PKCE_CODE_CHALLENGE_TIMEOUT of None": (
        _CLIENT,
        _case(_with_server(PKCE_CODE_CHALLENGE_TIMEOUT=None)),
    ),
    "a NONCE_CACHE_TIMEOUT that is not a number": (
        _CLIENT,
        _case(_with_server(NONCE_CACHE_TIMEOUT="soon")),
    ),
    "an infinite NONCE_CACHE_TIMEOUT": (
        _CLIENT,
        _case(_with_server(NONCE_CACHE_TIMEOUT=float("inf"))),
    ),
    "an unknown REQUEST_MODE": (
        "REQUEST_MODE",
        _case(_with_server(REQUEST_MODE="header")),
    ),
    "a REQUESTS_TIMEOUT of None": (
        "REQUESTS_TIMEOUT",
        _case(_with_server(REQUESTS_TIMEOUT=None)),
    ),
    "an HMAC ID token algorithm": (
        "ID_TOKEN_ALLOWED_ALGORITHMS",
        _case(_with_server(ID_TOKEN_ALLOWED_ALGORITHMS=["HS256"])),
    ),
    "an ID token algorithm that is a list": (
        _CLIENT,
        _case(_with_server(ID_TOKEN_ALLOWED_ALGORITHMS=[["RS256"]])),
    ),
    "a USE_NONCES that is not a bool": (
        _CLIENT,
        _case(_with_server(USE_NONCES="maybe")),
    ),
    "a login REQUIRE_VERIFIED_EMAIL that is not a bool": (
        _CLIENT,
        _case(_with_server(REQUIRE_VERIFIED_EMAIL="maybe")),
    ),
    "a REDIRECT_URI with a zero-width space": (
        "STEP_UP['REDIRECT_URI'] must have no space or hidden character",
        _case(_with_step_up(REDIRECT_URI="https://app.example/step\u200bup/callback")),
    ),
    "a REDIRECT_URI that is an enum member": (
        "STEP_UP['REDIRECT_URI']",
        _case(_with_step_up(REDIRECT_URI=_Url.STEP_UP)),
    ),
    "a TOKEN_ENDPOINT with a byte order mark": (
        "TOKEN_ENDPOINT",
        _case(_with_server(TOKEN_ENDPOINT="\ufeffhttps://kc.example/realms/r/token")),
    ),
    "a popup origin with a zero-width space": (
        "STEP_UP_POPUP_ORIGIN",
        _case(STEP_UP_POPUP_ORIGIN="https://app\u200b.example"),
    ),
    "an ISSUER with a zero-width space": (
        "ISSUER",
        _case(_with_server(ISSUER="https://kc.example/realms/r\u200b")),
    ),
    "an ISSUER with a space inside": (
        "ISSUER",
        _case(_with_server(ISSUER="https://kc.example/realms/my realm")),
    ),
    "an ISSUER that is not a URL": ("ISSUER", _case(_with_server(ISSUER="kc"))),
    "an ISSUER that is the discovery URL": (
        "ISSUER",
        _case(
            _with_server(
                ISSUER="https://kc.example/realms/r/.well-known/openid-configuration"
            )
        ),
    ),
    "an ISSUER that is the discovery URL with a slash at the end": (
        "ISSUER",
        _case(
            _with_server(
                ISSUER="https://kc.example/realms/r/.well-known/openid-configuration/"
            )
        ),
    ),
    "an ISSUER that is the discovery URL in upper case": (
        "ISSUER",
        _case(
            _with_server(
                ISSUER="https://kc.example/realms/r/.WELL-KNOWN/openid-configuration"
            )
        ),
    ),
    "an ISSUER with a query": (
        "ISSUER",
        _case(_with_server(ISSUER="https://t.b2clogin.com/t/v2.0/?p=b2c_1_x")),
    ),
    "an ISSUER with an empty query": (
        "ISSUER",
        _case(_with_server(ISSUER="https://kc.example/realms/r?")),
    ),
    "an ISSUER with a fragment": (
        "ISSUER",
        _case(_with_server(ISSUER="https://kc.example/realms/r#r")),
    ),
    "an ISSUER list with a discovery URL": (
        "ISSUER",
        _case(
            _with_server(
                ISSUER=[
                    "https://kc.example/realms/r",
                    "https://kc.example/realms/s/.well-known/openid-configuration",
                ]
            )
        ),
    ),
    "an ISSUER that is a template": (
        "ISSUER",
        _case(_with_server(ISSUER="https://login.microsoftonline.com/{tenantid}/v2.0")),
    ),
    "a CLAIM with a soft hyphen": (
        "STEP_UP['CLAIM']",
        _case(_with_step_up(CLAIM="ac\u00adr")),
    ),
    "a CLAIM with a variation selector": (
        "STEP_UP['CLAIM']",
        _case(_with_step_up(CLAIM="acr\ufe0f")),
    ),
    "a SATISFIED_BY level with a Hangul filler": (
        "STEP_UP['SATISFIED_BY']",
        _case(_with_step_up(SATISFIED_BY=["gold\u3164"])),
    ),
    "an ISSUER with a combining grapheme joiner": (
        "ISSUER",
        _case(_with_server(ISSUER="https://kc.example/realms/r\u034f")),
    ),
    "an ISSUER with a host that is not ASCII": (
        "ISSUER",
        _case(_with_server(ISSUER="https://kc.ex\u00e4mple/realms/r")),
    ),
    "a SUBJECT_CLAIM with a zero-width joiner": (
        "STEP_UP['SUBJECT_CLAIM']",
        _case(_with_step_up(SUBJECT_CLAIM="em\u200dail")),
    ),
    "a SUBJECT_FIELD with a space inside": (
        "STEP_UP['SUBJECT_FIELD']",
        _case(_with_step_up(SUBJECT_FIELD="e mail")),
    ),
    "a PROMPT with a word joiner": (
        "STEP_UP['PROMPT']",
        _case(_with_step_up(PROMPT="login\u2060")),
    ),
    "a PROMPT with two spaces between values": (
        "STEP_UP['PROMPT']",
        _case(_with_step_up(PROMPT="login  consent")),
    ),
    "a SATISFIED_BY level with a zero-width space": (
        "STEP_UP['SATISFIED_BY']",
        _case(_with_step_up(SATISFIED_BY=["gold\u200b"])),
    ),
    "no CLIENT_ID": ("CLIENT_ID", _case(_with_server(CLIENT_ID=None))),
    "a CLIENT_ID that is not text": ("CLIENT_ID", _case(_with_server(CLIENT_ID=42))),
    "a padded CLIENT_ID": ("CLIENT_ID", _case(_with_server(CLIENT_ID="app "))),
    "a CLIENT_ID with a zero-width space": (
        "CLIENT_ID",
        _case(_with_server(CLIENT_ID="ap\u200bp")),
    ),
    "an empty CLIENT_ID": ("CLIENT_ID", _case(_with_server(CLIENT_ID=""))),
    "a CLIENT_ID with a tab inside": (
        "CLIENT_ID",
        _case(_with_server(CLIENT_ID="my\tapp")),
    ),
    "a CLIENT_ID with a line break at the start": (
        "CLIENT_ID",
        _case(_with_server(CLIENT_ID="\napp")),
    ),
    "a CLIENT_SECRET with a line break at the end": (
        "CLIENT_SECRET",
        _case(_with_server(CLIENT_SECRET="secret\n")),
    ),
    "a CLIENT_SECRET that is not text": (
        "CLIENT_SECRET",
        _case(_with_server(CLIENT_SECRET=1234)),
    ),
    "a SCOPE without openid": ("SCOPE", _case(_with_server(SCOPE="profile email"))),
    "a SCOPE with openid only inside a value": (
        "SCOPE",
        _case(_with_server(SCOPE="openid_connect email")),
    ),
    "a SCOPE that is a list": ("SCOPE", _case(_with_server(SCOPE=["openid", "email"]))),
    "a SCOPE with two spaces between values": (
        "SCOPE",
        _case(_with_server(SCOPE="openid  email")),
    ),
    "an infinite REQUESTS_TIMEOUT": (
        "REQUESTS_TIMEOUT",
        _case(_with_server(REQUESTS_TIMEOUT=float("inf"))),
    ),
    "a REQUESTS_TIMEOUT over five minutes": (
        "REQUESTS_TIMEOUT",
        _case(_with_server(REQUESTS_TIMEOUT=(5, 301))),
    ),
    "a PKCE verifier length with padding": (
        "PKCE_CODE_VERIFIER_LENGTH",
        _case(_with_server(PKCE_CODE_VERIFIER_LENGTH=" 64")),
    ),
    "an endpoint claims query that is not JSON": (
        "AUTHORIZATION_ENDPOINT",
        _case(_with_server(AUTHORIZATION_ENDPOINT=f"{_KC_AUTH}?claims=not%20json")),
    ),
    "an endpoint claims query nested past the recursion limit": (
        "AUTHORIZATION_ENDPOINT",
        _case(
            _with_server(AUTHORIZATION_ENDPOINT=f"{_KC_AUTH}?claims=" + "%5B" * 100_000)
        ),
    ),
    "an endpoint claims query that is a JSON list": (
        "AUTHORIZATION_ENDPOINT",
        _case(_with_server(AUTHORIZATION_ENDPOINT=f"{_KC_AUTH}?claims=%5B1%5D")),
    ),
    "an endpoint claims query whose id_token is not an object": (
        "AUTHORIZATION_ENDPOINT",
        _case(
            _with_server(
                AUTHORIZATION_ENDPOINT=f"{_KC_AUTH}?claims=%7B%22id_token%22%3A%22x%22%7D"
            )
        ),
    ),
    "a blank endpoint claims query": (
        "AUTHORIZATION_ENDPOINT",
        _case(_with_server(AUTHORIZATION_ENDPOINT=f"{_KC_AUTH}?claims=")),
    ),
    "an endpoint with two claims queries": (
        "AUTHORIZATION_ENDPOINT",
        _case(
            _with_server(
                AUTHORIZATION_ENDPOINT=f"{_KC_AUTH}?claims=%7B%7D&claims=%7B%7D"
            )
        ),
    ),
    "an endpoint query that sets Prompt in another case": (
        "AUTHORIZATION_ENDPOINT",
        _case(_with_server(AUTHORIZATION_ENDPOINT=f"{_KC_AUTH}?Prompt=none")),
    ),
    "a PROMPT of none in capitals": (
        "STEP_UP['PROMPT']",
        _case(_with_step_up(PROMPT="login NONE")),
    ),
    "a PROMPT in capitals": ("STEP_UP['PROMPT']", _case(_with_step_up(PROMPT="LOGIN"))),
    # create opens self-registration, where no one can prove a factor on
    # the account that started the step-up.
    "a PROMPT of create": ("STEP_UP['PROMPT']", _case(_with_step_up(PROMPT="create"))),
    "a PROMPT with a value that OpenID Connect does not define": (
        "STEP_UP['PROMPT']",
        _case(_with_step_up(PROMPT="login reauthenticate")),
    ),
    "a PROMPT that is not ASCII": (
        "STEP_UP['PROMPT']",
        _case(_with_step_up(PROMPT="log\u0456n")),
    ),
    "a CLIENT_ID that is not ASCII": (
        "CLIENT_ID",
        _case(_with_server(CLIENT_ID="app-\u00e9")),
    ),
    "a CLIENT_ID with a no-break space inside": (
        "CLIENT_ID",
        _case(_with_server(CLIENT_ID="my\u00a0app")),
    ),
    "a CLIENT_SECRET that is not ASCII": (
        "CLIENT_SECRET",
        _case(_with_server(CLIENT_SECRET="s\u00e9cret")),
    ),
    "a CLIENT_SECRET with a tab inside": (
        "CLIENT_SECRET",
        _case(_with_server(CLIENT_SECRET="sec\tret")),
    ),
    "a CLIENT_SECRET with a zero-width space inside": (
        "CLIENT_SECRET",
        _case(_with_server(CLIENT_SECRET="sec\u200bret")),
    ),
    "an endpoint claims query that asks for a level that SATISFIED_BY lacks": (
        "AUTHORIZATION_ENDPOINT",
        _case(
            _with_server(
                AUTHORIZATION_ENDPOINT=_asking_for(
                    {"id_token": {"acr": {"essential": True, "value": "silver"}}}
                )
            )
        ),
    ),
    "an endpoint claims query that asks for levels that SATISFIED_BY lacks": (
        "AUTHORIZATION_ENDPOINT",
        _case(
            _with_server(
                AUTHORIZATION_ENDPOINT=_asking_for(
                    {"id_token": {"acr": {"values": ["gold", "silver"]}}}
                )
            )
        ),
    ),
    "an endpoint claims query whose values text is a level SATISFIED_BY lacks": (
        "AUTHORIZATION_ENDPOINT",
        _case(
            _with_server(
                AUTHORIZATION_ENDPOINT=_asking_for(
                    {"id_token": {"acr": {"values": "silver"}}}
                )
            )
        ),
    ),
    "an endpoint claims query that asks for a level that is not text": (
        "AUTHORIZATION_ENDPOINT",
        _case(
            _with_server(
                AUTHORIZATION_ENDPOINT=_asking_for(
                    {"id_token": {"acr": {"value": None}}}
                )
            )
        ),
    ),
    "an endpoint claims query in another case": (
        "AUTHORIZATION_ENDPOINT",
        _case(_with_server(AUTHORIZATION_ENDPOINT=f"{_KC_AUTH}?Claims=%7B%7D")),
    ),
}


_TENANT = "5b3c6a3e-1f2d-4c5b-9a8e-0d1c2b3a4f5e"
_B2C = "https://t.b2clogin.com/t.onmicrosoft.com"
_ENTRA = f"https://login.microsoftonline.com/{_TENANT}"
#: An Entra ID authentication context asked for in the ID token.
_ENTRA_CONTEXT = {"id_token": {"acrs": {"essential": True, "value": "c1"}}}


def _provider(issuer, endpoints, client_id, scope="openid email", **step_up):
    """A step-up server with the shape of a documented provider."""
    authorize, token, keys = endpoints
    return {
        **KEYCLOAK,
        "ISSUER": issuer,
        "AUTHORIZATION_ENDPOINT": authorize,
        "TOKEN_ENDPOINT": token,
        "JWKS_ENDPOINT": keys,
        "CLIENT_ID": client_id,
        "SCOPE": scope,
        "STEP_UP": {**KEYCLOAK["STEP_UP"], **step_up},
    }


#: The real values of each documented provider. Each new rule must accept
#: them all.
DOCUMENTED_PROVIDERS = {
    "keycloak": KEYCLOAK,
    "wso2": _provider(
        "https://is.example:9443/oauth2/token",
        (
            "https://is.example:9443/oauth2/authorize",
            "https://is.example:9443/oauth2/token",
            "https://is.example:9443/oauth2/jwks",
        ),
        "Xw3_kq9ZfJ0aLmN1pQrStUvWxYz",
        CLAIM="amr",
        SATISFIED_BY=["totp"],
    ),
    "b2c": _provider(
        f"https://t.b2clogin.com/{_TENANT}/v2.0/",
        (
            f"{_B2C}/oauth2/v2.0/authorize?p=b2c_1_stepup",
            f"{_B2C}/oauth2/v2.0/token?p=b2c_1_stepup",
            f"{_B2C}/discovery/v2.0/keys?p=b2c_1_stepup",
        ),
        _TENANT,
        # The provider guide keeps the B2C scope at openid.
        scope="openid",
        CLAIM="tfp",
        SATISFIED_BY=["B2C_1_stepup"],
        PROMPT="login",
        SUBJECT_CLAIM="emails",
    ),
    "entra": _provider(
        f"{_ENTRA}/v2.0",
        (
            f"{_ENTRA}/oauth2/v2.0/authorize?"
            + urlencode({"claims": json.dumps(_ENTRA_CONTEXT)}),
            f"{_ENTRA}/oauth2/v2.0/token",
            f"{_ENTRA}/discovery/v2.0/keys",
        ),
        _TENANT,
        CLAIM="acrs",
        SATISFIED_BY=["c1"],
        SUBJECT_CLAIM="oid",
        SUBJECT_FIELD="email",
    ),
}


class TestDocumentedProviders(TestCase):
    """Every rule must accept the real settings of each documented
    provider: Keycloak 26, WSO2 IS 7.x, Azure AD B2C and single-tenant
    Microsoft Entra ID."""

    def setUp(self):
        cache.clear()

    def test_each_documented_provider_passes_the_check_and_starts_a_flow(self):
        """A rule that refuses one of them breaks a supported setup. The
        B2C user flow stays in the query of the authorization URL."""
        with override_settings(**_case(DOCUMENTED_PROVIDERS)):
            for name, server in DOCUMENTED_PROVIDERS.items():
                with self.subTest(name):
                    self.assertEqual(step_up_problems(name), [])
                    url, state = build_step_up_url(name)

                    self.assertIsNotNone(cache.get(_step_up_state_key(state)))
                    self.assertEqual(
                        parse_qs(urlparse(url).query)["client_id"],
                        [server["CLIENT_ID"]],
                    )
            self.assertEqual(check_step_up_configuration(), [])
            b2c_url, _ = build_step_up_url("b2c")
            entra_url, _ = build_step_up_url("entra")

        self.assertEqual(parse_qs(urlparse(b2c_url).query)["p"], ["b2c_1_stepup"])
        [entra_claims] = parse_qs(urlparse(entra_url).query)["claims"]
        self.assertEqual(
            json.loads(entra_claims)["id_token"]["acrs"],
            _ENTRA_CONTEXT["id_token"]["acrs"],
        )


class TestServerSettings(TestCase):
    """Tests for function step_up_problems with a server of the wrong type"""

    def test_a_server_that_is_not_a_dict_has_no_step_up_block(self):
        """A server value of the wrong type is read as an empty server."""
        for value in ("kc", ["kc"], 5):
            with (
                self.subTest(value=value),
                override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": value}),
            ):
                self.assertIn("there is no STEP_UP block", step_up_problems("kc"))


class TestOneRuleList(TestCase):
    """``step_up_problems`` is the one list of rules for a step-up server."""

    def setUp(self):
        cache.clear()

    def test_good_settings_pass_the_check_and_start_a_flow(self):
        """The base of each row below. Without this, a rule that refuses
        everything would pass the table."""
        with override_settings(**_case()):
            self.assertEqual(step_up_problems("kc"), [])
            self.assertEqual(check_step_up_configuration(), [])
            _, state = build_step_up_url("kc")

            self.assertIsNotNone(cache.get(_step_up_state_key(state)))

    def test_the_check_and_the_builder_refuse_the_same_settings(self):
        """Each row gives one oidc.E003 error, which names the setting that
        the row breaks. The builder refuses the row
        with ValueError and the same words, and stores no state. A client
        that cannot read its settings raises TypeError or
        ImproperlyConfigured, which a start view that catches ValueError
        does not catch."""
        for case, (setting, overrides) in BROKEN.items():
            with (
                self.subTest(case),
                override_settings(**overrides),
                patch("oidc.stepup.add_to_cache") as store,
            ):
                problems = step_up_problems("kc")
                errors = check_step_up_configuration()

                self.assertEqual(len(problems), 1, problems)
                self.assertIn(setting, problems[0])
                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn(problems[0], errors[0].msg)
                with self.assertRaises(ValueError) as raised:
                    build_step_up_url("kc")
                self.assertIn(problems[0], str(raised.exception))
                store.assert_not_called()

    def test_unset_client_secret_and_scope_are_accepted(self):
        """A public client with PKCE has no secret. Without SCOPE the client
        sends the default, openid."""
        without_scope = {k: v for k, v in KEYCLOAK.items() if k != "SCOPE"}
        for case, server in (
            ("no CLIENT_SECRET", {**KEYCLOAK, "CLIENT_SECRET": None}),
            ("an empty CLIENT_SECRET", {**KEYCLOAK, "CLIENT_SECRET": ""}),
            ("no SCOPE", without_scope),
        ):
            with self.subTest(case), override_settings(**_case({"kc": server})):
                self.assertEqual(step_up_problems("kc"), [])
                _, state = build_step_up_url("kc")

                self.assertIsNotNone(cache.get(_step_up_state_key(state)))

    def test_a_client_id_with_a_space_inside_is_accepted(self):
        """RFC 6749 allows a space in a client ID, and the aud check
        compares the text exactly. The positive half of the CLIENT_ID
        rows."""
        with override_settings(**_case(_with_server(CLIENT_ID="my app"))):
            self.assertEqual(step_up_problems("kc"), [])
            url, _ = build_step_up_url("kc")

        self.assertEqual(parse_qs(urlparse(url).query)["client_id"], ["my app"])

    def test_the_client_secret_is_not_in_the_problem(self):
        """The check prints its errors, and the builder raises with them."""
        secret = "s3cr3t-value"
        for value in (f"{secret}\n", f"{secret}\u00e9"):
            with (
                self.subTest(value=ascii(value)),
                override_settings(**_case(_with_server(CLIENT_SECRET=value))),
            ):
                problems = step_up_problems("kc")

                self.assertEqual(len(problems), 1)
                self.assertIn("CLIENT_SECRET", problems[0])
                self.assertNotIn(secret, problems[0])

    def test_a_client_secret_of_visible_ascii_with_inner_spaces_is_accepted(self):
        """RFC 6749 Appendix A.2 allows each character from %x20 to %x7E.
        The positive half of the CLIENT_SECRET rows."""
        secret = "a~b c!" + "".join(chr(code) for code in range(0x21, 0x7F))
        with override_settings(**_case(_with_server(CLIENT_SECRET=secret))):
            self.assertEqual(step_up_problems("kc"), [])

    def test_each_defined_prompt_value_is_accepted(self):
        """OpenID Connect defines login, consent and select_account. The
        positive half of the PROMPT rows."""
        for prompt in (
            "login",
            "consent",
            "select_account",
            "login consent",
        ):
            with (
                self.subTest(prompt=prompt),
                override_settings(**_case(_with_step_up(PROMPT=prompt))),
            ):
                self.assertEqual(step_up_problems("kc"), [])
                url, _ = build_step_up_url("kc")

                self.assertEqual(parse_qs(urlparse(url).query)["prompt"], [prompt])

    def test_a_pkce_verifier_length_of_digit_text_is_accepted(self):
        """Login reads the length with int(), and settings often come from
        the environment. The flow stores a verifier of that length."""
        with override_settings(**_case(_with_server(PKCE_CODE_VERIFIER_LENGTH="96"))):
            self.assertEqual(step_up_problems("kc"), [])
            _, state = build_step_up_url("kc")

        verifier = cache.get(_step_up_state_key(state))["code_verifier"]
        self.assertEqual(len(verifier), 96)

    def test_a_requests_timeout_up_to_five_minutes_is_accepted(self):
        """The positive half of the REQUESTS_TIMEOUT rows."""
        for timeout in (300, 2.5, (5, 300)):
            with (
                self.subTest(timeout=timeout),
                override_settings(**_case(_with_server(REQUESTS_TIMEOUT=timeout))),
            ):
                self.assertEqual(step_up_problems("kc"), [])

    def test_an_endpoint_claims_query_without_id_token_is_accepted(self):
        """Step-up adds the id_token member. The positive half of the claims
        rows."""
        endpoint = f"{_KC_AUTH}?claims=%7B%22userinfo%22%3A%7B%22email%22%3Anull%7D%7D"
        with override_settings(**_case(_with_server(AUTHORIZATION_ENDPOINT=endpoint))):
            self.assertEqual(step_up_problems("kc"), [])
            url, _ = build_step_up_url("kc")

        claims = parse_qs(urlparse(url).query)["claims"]
        self.assertEqual(
            json.loads(claims[0]),
            {
                "userinfo": {"email": None},
                "id_token": {"auth_time": {"essential": True}},
            },
        )

    def test_an_endpoint_claims_query_that_asks_for_held_levels_is_accepted(self):
        """The positive half of the rows that ask for a level. A request for
        another claim is not compared with SATISFIED_BY."""
        for claims in (
            {"id_token": {"acr": {"essential": True, "value": "gold"}}},
            {"id_token": {"acr": {"values": ["gold"]}}},
            {"id_token": {"acr": None, "email": {"value": "a@example.com"}}},
        ):
            endpoint = _asking_for(claims)
            with (
                self.subTest(claims=claims),
                override_settings(
                    **_case(_with_server(AUTHORIZATION_ENDPOINT=endpoint))
                ),
            ):
                self.assertEqual(check_step_up_configuration(), [])
                _, state = build_step_up_url("kc")

                self.assertIsNotNone(cache.get(_step_up_state_key(state)))

    def test_a_blank_name_for_a_server_that_is_not_a_dict_is_not_a_name_problem(
        self,
    ):
        """Only a server with step-up needs a usable name."""
        with override_settings(**_case({"kc": KEYCLOAK, "": "not a dict"})):
            messages = [error.msg for error in check_step_up_configuration()]

        self.assertFalse(
            [msg for msg in messages if "a name that is text" in msg], messages
        )

    def test_a_list_of_issuers_is_accepted(self):
        """A multi-tenant Microsoft Entra ID app accepts the issuer of each
        tenant that it serves. The ID token check accepts a list."""
        issuers = ["https://login.example/t1/v2.0", "https://login.example/t2/v2.0"]
        for issuer in (issuers, tuple(issuers)):
            with (
                self.subTest(issuer=issuer),
                override_settings(**_case(_with_server(ISSUER=issuer))),
            ):
                self.assertEqual(check_step_up_configuration(), [])
                _, state = build_step_up_url("kc")

                self.assertIsNotNone(cache.get(_step_up_state_key(state)))

    def test_a_mapped_subject_claim_is_accepted(self):
        """The positive half of the claim map rows above."""
        mapping = {"MAP_CLAIM_TO_MODEL": {"upn": "email"}}
        servers = _with_step_up(SUBJECT_CLAIM="upn")
        with override_settings(**_case(servers, OPENID_CONNECT_VIEWSET_CONFIG=mapping)):
            self.assertEqual(check_step_up_configuration(), [])
            _, state = build_step_up_url("kc")

            self.assertIsNotNone(cache.get(_step_up_state_key(state)))

    def test_an_empty_subject_setting_means_unset(self):
        """As at run time, and as for PROMPT and the time settings. A value
        from the environment is "" when it is not set. A blank value is
        still refused, as a row above shows."""
        for setting in ("SUBJECT_CLAIM", "SUBJECT_FIELD"):
            block = {**KEYCLOAK["STEP_UP"], setting: ""}
            with (
                self.subTest(setting=setting),
                override_settings(**_case({"kc": {**KEYCLOAK, "STEP_UP": block}})),
            ):
                self.assertEqual(subject_binding(block), subject_binding({}))
                self.assertEqual(check_step_up_configuration(), [])
                _, state = build_step_up_url("kc")

                self.assertIsNotNone(cache.get(_step_up_state_key(state)))

    def test_the_check_reports_every_problem_and_the_builder_the_first(self):
        """A second problem must not hide behind the first in the check."""
        servers = _with_step_up(CLAIM="", MAX_AGE=-1)
        with override_settings(**_case(servers)):
            problems = step_up_problems("kc")
            errors = check_step_up_configuration()

            self.assertEqual(len(problems), 2)
            self.assertEqual([e.id for e in errors], ["oidc.E003"] * 2)
            with self.assertRaisesMessage(ValueError, problems[0]):
                build_step_up_url("kc")

    def test_a_server_without_step_up_has_one_problem(self):
        """The builder names it. The check skips such a server."""
        for name in ("unknown", None, ["kc"]):
            with (
                self.subTest(name=name),
                override_settings(**_case()),
            ):
                self.assertEqual(step_up_problems(name), ["there is no STEP_UP block"])
                with self.assertRaisesMessage(ValueError, "no STEP_UP block"):
                    build_step_up_url(name)

    def test_a_shared_setting_is_reported_once(self):
        """A cache or popup origin problem is not repeated for each server."""
        servers = {**_with_step_up(), "kc2": _with_step_up()["kc"]}
        with override_settings(**_case(servers, STEP_UP_POPUP_ORIGIN="*")):
            errors = check_step_up_configuration()

            self.assertEqual(len(errors), 1)
            self.assertIn("STEP_UP_POPUP_ORIGIN", errors[0].msg)
            for name in ("kc", "kc2"):
                self.assertIn("STEP_UP_POPUP_ORIGIN", step_up_problems(name)[0])

    def test_a_claim_map_that_is_not_a_dict_is_one_problem(self):
        """The subject binding is unresolved with such a map, but the map is
        the one bad setting."""
        viewset_config = {"MAP_CLAIM_TO_MODEL": [["upn", "email"]]}
        with override_settings(**_case(OPENID_CONNECT_VIEWSET_CONFIG=viewset_config)):
            self.assertEqual(
                step_up_problems("kc"),
                ["OPENID_CONNECT_VIEWSET_CONFIG['MAP_CLAIM_TO_MODEL'] must be a dict"],
            )


class TestServerName(TestCase):
    """The state stores the server name, so a step-up server needs a name
    that is text and not blank."""

    def setUp(self):
        cache.clear()

    def test_a_bad_name_is_a_problem_of_that_server_only(self):
        """Another server's bad name must not stop a valid server."""
        for name in (5, "  "):
            servers = {**_with_step_up(), name: KEYCLOAK}
            with self.subTest(name=name), override_settings(**_case(servers)):
                self.assertEqual(step_up_problems("kc"), [])
                problems = server_problems(name)

                self.assertEqual(len(problems), 1)
                self.assertIn("must have a name that is text", problems[0])

    def test_the_check_reports_each_bad_name(self):
        """oidc.E003 reads the problems of each step-up server, so it shows
        every bad name, and no problem for the valid server."""
        for name in (7, "", " "):
            servers = {**_with_step_up(), name: KEYCLOAK}
            with self.subTest(name=name), override_settings(**_case(servers)):
                errors = check_step_up_configuration()

                self.assertEqual([e.id for e in errors], ["oidc.E003"])
                self.assertIn(
                    f"a name that is text and not blank, not {name!r}", errors[0].msg
                )
                self.assertNotIn("kc:", errors[0].msg)


class TestProviderEndpointScheme(TestCase):
    """The token request carries the code, the PKCE verifier and the client
    secret, and the JWKS keys verify the ID token. So each provider endpoint
    must use https, except on a loopback host."""

    def setUp(self):
        cache.clear()

    def _assert_http_is_refused(self, key):
        url = KEYCLOAK[key].replace("https://", "http://", 1)
        with override_settings(**_case(_with_server(**{key: url}))):
            problems = step_up_problems("kc")

        self.assertEqual(len(problems), 1)
        self.assertIn(key, problems[0])
        self.assertIn("https", problems[0])

    def test_an_http_authorization_endpoint_is_refused(self):
        """The popup would send the user to the provider in clear text."""
        self._assert_http_is_refused("AUTHORIZATION_ENDPOINT")

    def test_an_http_token_endpoint_is_refused(self):
        """The token request carries the code and the client secret."""
        self._assert_http_is_refused("TOKEN_ENDPOINT")

    def test_an_http_jwks_endpoint_is_refused(self):
        """A key read in clear text could be swapped on the way."""
        self._assert_http_is_refused("JWKS_ENDPOINT")

    def test_an_http_endpoint_on_a_loopback_host_is_accepted(self):
        """A local test provider has no certificate."""
        for host in ("localhost", "127.0.0.1", "127.8.9.10:8080", "[::1]:8080"):
            endpoints = {
                key: KEYCLOAK[key].replace("https://kc.example", f"http://{host}")
                for key in ("AUTHORIZATION_ENDPOINT", "TOKEN_ENDPOINT", "JWKS_ENDPOINT")
            }
            with (
                self.subTest(host=host),
                override_settings(**_case(_with_server(**endpoints))),
            ):
                self.assertEqual(step_up_problems("kc"), [])

    def test_an_http_endpoint_on_a_host_that_only_starts_like_loopback_is_refused(
        self,
    ):
        """Only the host itself counts, not a name that starts the same."""
        for host in (
            "localhost.example",
            "127.0.0.1.example",
            "10.0.0.5",
            "[::ffff:127.0.0.1]",
        ):
            url = f"http://{host}/realms/r/token"
            with (
                self.subTest(host=host),
                override_settings(**_case(_with_server(TOKEN_ENDPOINT=url))),
            ):
                self.assertEqual(len(step_up_problems("kc")), 1)


class TestLoopbackHost(TestCase):
    """Tests for function is_loopback_host"""

    def test_localhost_and_the_loopback_networks_are_loopback(self):
        """``localhost``, ``127.0.0.0/8`` and ``::1`` are loopback."""
        for host in ("localhost", "127.0.0.1", "127.8.9.10", "::1"):
            with self.subTest(host=host):
                self.assertTrue(is_loopback_host(host))

    def test_an_ipv4_mapped_loopback_address_is_not_loopback(self):
        """Python 3.11 and 3.12 disagree on these, so the rule refuses them
        on every version."""
        for host in ("::ffff:127.0.0.1", "::ffff:7f00:1"):
            with self.subTest(host=host):
                self.assertFalse(is_loopback_host(host))

    def test_other_hosts_are_not_loopback(self):
        """A name or address outside the loopback networks is refused."""
        for host in (None, "", "localhost.example", "10.0.0.5", "::2", "0.0.0.0"):
            with self.subTest(host=host):
                self.assertFalse(is_loopback_host(host))
