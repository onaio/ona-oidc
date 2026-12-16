"""Tests for module oidc.client: a list of issuers in the ID token check"""

import json
import time
from unittest.mock import MagicMock, patch

from django.test import TestCase
from django.test.utils import override_settings

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from oidc.client import OpenIDClient

_TENANTS = (
    "https://login.microsoftonline.com/5b3c6a3e-1f2d-4c5b-9a8e-0d1c2b3a4f5e/v2.0",
    "https://login.microsoftonline.com/0d1c2b3a-4f5e-4c5b-9a8e-5b3c6a3e1f2d/v2.0",
)

_SERVER = {
    "AUTHORIZATION_ENDPOINT": "https://idp.example/authorize",
    "CLIENT_ID": "app",
    "CLIENT_SECRET": "secret",
    "JWKS_ENDPOINT": "https://idp.example/jwks",
    "TOKEN_ENDPOINT": "https://idp.example/token",
}


class TestIssuerList(TestCase):
    """A multi-tenant Microsoft Entra ID app lists the issuer of each tenant
    that it accepts. The tokens are signed with a real RSA key, and only
    the JWKS request is replaced."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(RSAAlgorithm.to_jwk(cls.private_key.public_key()))
        cls.jwks = {"keys": [{**jwk, "kid": "k1"}]}

    def _token(self, iss):
        """Signed as JWS, because ``jwt.encode`` refuses an iss that is not
        text, and a provider can still send one."""
        now = int(time.time())
        claims = {"aud": "app", "iat": now, "exp": now + 300, "sub": "u1", "iss": iss}
        return jwt.PyJWS().encode(
            json.dumps(claims).encode(),
            self.private_key,
            algorithm="RS256",
            headers={"kid": "k1"},
        )

    def _verify(self, issuer, iss):
        server = {**_SERVER, "ISSUER": issuer, "USE_NONCES": False}
        response = MagicMock(status_code=200, **{"json.return_value": self.jwks})
        with (
            override_settings(OPENID_CONNECT_AUTH_SERVERS={"idp": server}),
            patch.object(requests, "get", return_value=response),
        ):
            return OpenIDClient("idp").verify_and_decode_id_token(self._token(iss))

    def test_each_listed_issuer_is_accepted(self):
        """The second entry must pass too, not only the first. A tuple
        works as a list does."""
        for issuer in (list(_TENANTS), _TENANTS):
            for iss in _TENANTS:
                with self.subTest(issuer=type(issuer).__name__, iss=iss):
                    self.assertEqual(self._verify(issuer, iss)["iss"], iss)

    def test_an_issuer_that_is_not_listed_is_refused(self):
        """Another tenant, a part of a listed issuer, and an iss claim that
        is itself a list are all refused. The positive half is the test
        above."""
        for iss in (
            "https://login.microsoftonline.com/ffffffff-0000-4000-8000-000000000000/v2.0",
            "https://login.microsoftonline.com/",
            _TENANTS[0][:-5],
            [_TENANTS[0]],
        ):
            with self.subTest(iss=iss), self.assertRaises(jwt.InvalidIssuerError):
                self._verify(list(_TENANTS), iss)
