"""Cache backends that reproduce real backends' failure modes in tests."""

import os
import unittest
import uuid

from django.core.cache.backends.base import InvalidCacheKey, memcache_key_warnings
from django.core.cache.backends.locmem import LocMemCache
from django.test.utils import override_settings

#: A Redis server for the tests that need a real one. CI sets it.
TEST_REDIS_URL = os.environ.get("OIDC_TEST_REDIS_URL")

_MISSING_REDIS = "CI is set, so OIDC_TEST_REDIS_URL must be set too"


def _in_ci() -> bool:
    """Whether the ``CI`` variable is true, as GitHub Actions sets it."""
    return os.environ.get("CI", "").strip().lower() in ("1", "true")


def needs_test_redis(test_class):
    """Run ``test_class`` only with ``TEST_REDIS_URL``.

    Without it, the tests skip locally and fail in CI, where a skip would
    hide that the Redis tests did not run.
    """
    if TEST_REDIS_URL:
        return test_class
    if not _in_ci():
        return unittest.skip("OIDC_TEST_REDIS_URL is not set")(test_class)

    def fail(self):
        self.fail(_MISSING_REDIS)

    return type(
        test_class.__name__,
        (test_class,),
        {
            "setUp": fail,
            "__doc__": test_class.__doc__,
            "__module__": test_class.__module__,
            "__qualname__": test_class.__qualname__,
        },
    )


def use_test_redis(test):
    """Make ``TEST_REDIS_URL`` the default cache until ``test`` ends.

    Each call gets a key prefix of its own, so the test starts with no
    entries. A flush would also delete the other entries on the server. The
    test's entries stay until they expire.
    """
    redis = override_settings(
        CACHES={
            "default": {
                "BACKEND": "django.core.cache.backends.redis.RedisCache",
                "LOCATION": TEST_REDIS_URL,
                "KEY_PREFIX": f"oidc-test-{uuid.uuid4().hex}",
            }
        }
    )
    redis.enable()
    test.addCleanup(redis.disable)


class SilentSetFailureCache(LocMemCache):
    """
    Drops every ``set`` without an error, as Django's database cache
    backend does when the write raises a database error.
    """

    def set(self, *args, **kwargs):
        return None


class RefusedWriteCache(LocMemCache):
    """
    Stores nothing. ``add`` reports the failure, as Redis and Memcached
    backends do when the server refuses the write.
    """

    def add(self, *args, **kwargs):
        return False

    def set(self, *args, **kwargs):
        return None


class ForgetfulCache(LocMemCache):
    """
    Reports success for ``add`` and stores nothing, as a cache with
    ``default_noreply`` or one that evicts the entry at once does.
    """

    def add(self, *args, **kwargs):
        return True


class UnreachableCache(LocMemCache):
    """
    Raises on ``add``, as Redis and Memcached backends do when the
    connection fails.
    """

    def add(self, key, *args, **kwargs):
        raise ConnectionError(f"lost the connection while storing {key}")


class MemcachedKeyRulesCache(LocMemCache):
    """
    Raises for a key that Memcached refuses, as Django's Memcached backends
    do. Local memory only warns.
    """

    def validate_key(self, key):
        for warning in memcache_key_warnings(key):
            raise InvalidCacheKey(warning)
