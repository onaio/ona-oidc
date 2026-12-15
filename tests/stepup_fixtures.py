"""Shared settings and helpers for the step-up tests"""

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
