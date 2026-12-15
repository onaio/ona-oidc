"""Shared settings and helpers for the step-up tests"""

import math
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from django.core.cache import cache

from oidc.client import OpenIDClient
from oidc.stepup import _step_up_state_key, build_step_up_url, redeem_step_up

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
    # Required with a STEP_UP block.
    "ISSUER": "https://kc.example/realms/r",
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

# The STEP_UP block that README.md shows, with its three keys only. The
# other keys take their defaults.
README_STEP_UP = {
    "REDIRECT_URI": "https://app.example/stepup/callback",
    "CLAIM": "acr",
    "SATISFIED_BY": ["gold"],
}

# A second step-up server that identifies people by username, not email.
BY_USERNAME = {
    **KEYCLOAK,
    "STEP_UP": {**KEYCLOAK["STEP_UP"], "SUBJECT_CLAIM": "preferred_username"},
}


def next_second():
    """An auth_time in the second after now. The callback refuses an
    auth_time in the second in which the flow started, and a flow that a
    test starts now starts in this second."""
    return math.floor(time.time()) + 1


def flow_nonce(state):
    """The nonce the step-up started as ``state`` sent, as a provider echoes it."""
    return (cache.get(_step_up_state_key(state)) or {}).get("nonce")


@contextmanager
def provider_returns(claims):
    """A provider whose ID token decodes to ``claims``.

    ``jwt.decode`` is patched, so its checks (signature, ``iss``, ``aud``,
    ``exp``, ``iat``) are skipped. The client's nonce check still runs.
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


def _with_redirect_uri(uri):
    return {"kc": {**KEYCLOAK, "STEP_UP": {**KEYCLOAK["STEP_UP"], "REDIRECT_URI": uri}}}


class ClearsCache:
    """Clear the cache before each test."""

    def setUp(self):
        cache.clear()
