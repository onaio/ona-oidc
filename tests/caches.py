"""Cache backends that reproduce real backends' failure modes in tests."""

from django.core.cache.backends.base import InvalidCacheKey, memcache_key_warnings
from django.core.cache.backends.locmem import LocMemCache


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
