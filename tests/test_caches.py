"""Tests for the cache helpers in tests/caches.py"""

import unittest
import uuid

from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

from tests.caches import TEST_REDIS_URL, use_test_redis


@unittest.skipUnless(TEST_REDIS_URL, "OIDC_TEST_REDIS_URL is not set")
class TestUseTestRedis(SimpleTestCase):
    """The Redis server can be a developer's own, or shared by parallel
    test processes."""

    def test_the_other_entries_on_the_server_stay(self):
        """A flush of the database would delete them."""
        outside = override_settings(
            CACHES={
                "default": {
                    "BACKEND": "django.core.cache.backends.redis.RedisCache",
                    "LOCATION": TEST_REDIS_URL,
                    "KEY_PREFIX": f"outside-{uuid.uuid4().hex}",
                }
            }
        )
        with outside:
            cache.set("kept", "value", 60)

        def delete_kept():
            with outside:
                cache.delete("kept")

        self.addCleanup(delete_kept)

        use_test_redis(self)

        with outside:
            self.assertEqual(cache.get("kept"), "value")

    def test_each_test_starts_with_no_entries(self):
        """An entry from an earlier test would change the result of a later
        one."""
        use_test_redis(self)
        cache.set("entry", "earlier test", 60)
        self.assertEqual(cache.get("entry"), "earlier test")

        use_test_redis(self)

        self.assertIsNone(cache.get("entry"))
