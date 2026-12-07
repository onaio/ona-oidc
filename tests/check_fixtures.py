"""Shared settings for the system check tests"""

from tests.stepup_fixtures import KEYCLOAK

_LOCMEM = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}


def _with_step_up(**overrides):
    return {"kc": {**KEYCLOAK, "STEP_UP": {**KEYCLOAK["STEP_UP"], **overrides}}}
