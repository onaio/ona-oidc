"""Cache backends that reproduce real backends' failure modes in tests."""

import os
import uuid

from django.core.cache.backends.base import InvalidCacheKey, memcache_key_warnings
from django.core.cache.backends.locmem import LocMemCache
from django.test.utils import override_settings

#: A Redis server for the tests that need a real one. CI sets it.
TEST_REDIS_URL = os.environ.get("OIDC_TEST_REDIS_URL")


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
