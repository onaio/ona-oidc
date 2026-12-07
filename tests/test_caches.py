"""Tests for the cache helpers in tests/caches.py"""

import os
import unittest
import uuid
from unittest.mock import patch

from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

from tests.caches import TEST_REDIS_URL, needs_test_redis, use_test_redis


def _probe_class():
    """A test class made in a function, so that discovery does not run it."""

    class Probe(unittest.TestCase):
        def test_nothing(self):
            """Passes when it runs."""

    return Probe


def _run(test_class) -> unittest.TestResult:
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(test_class).run(result)
    return result


class TestNeedsTestRedis(SimpleTestCase):
    """A skip in CI would hide that the Redis tests did not run."""

    def _run_with(self, url, ci):
        """Run a decorated probe with ``url`` as the server and ``ci`` as the
        CI variable. None removes the variable."""
        with (
            patch("tests.caches.TEST_REDIS_URL", url),
            patch.dict(os.environ, {"CI": ci or ""}),
        ):
            if ci is None:
                del os.environ["CI"]
            self.assertEqual(os.environ.get("CI"), ci)
            return _run(needs_test_redis(_probe_class()))

    def test_without_a_server_the_tests_skip_outside_ci(self):
        """A value that is not true is not CI, though the text is truthy."""
        for ci in (None, "", "false", "0"):
            with self.subTest(ci=ci):
                result = self._run_with(None, ci)

                self.assertEqual(len(result.skipped), 1)
                self.assertEqual(result.failures, [])
                self.assertEqual(result.errors, [])

    def test_without_a_server_the_tests_fail_in_ci(self):
        """GitHub Actions sets CI to true."""
        for ci in ("true", "True", "1"):
            with self.subTest(ci=ci):
                result = self._run_with(None, ci)

                self.assertEqual(result.skipped, [])
                self.assertEqual(len(result.failures), 1)
                self.assertIn("OIDC_TEST_REDIS_URL", result.failures[0][1])

    def test_with_a_server_the_tests_run(self):
        """In CI and outside it."""
        for ci in (None, "true"):
            with self.subTest(ci=ci):
                result = self._run_with("redis://localhost:6379/0", ci)

                self.assertEqual(result.testsRun, 1)
                self.assertTrue(result.wasSuccessful())
                self.assertEqual(result.skipped, [])


@needs_test_redis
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
