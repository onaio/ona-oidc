"""Tests for module oidc.stepup_grants"""

import enum
import time
import uuid
from unittest.mock import patch

from django.core.cache import cache
from django.core.management import call_command
from django.db import OperationalError, transaction
from django.test import TestCase, TransactionTestCase
from django.test.utils import override_settings

from oidc.stepup_grants import _grant_key, grant_ttl, issue_grant, spend_grant
from oidc.utils import CacheWriteFailed
from tests.caches import needs_test_redis, use_test_redis
from tests.error_reports import escaped_frames, reported_locals

_DUMMY = {"default": {"BACKEND": "django.core.cache.backends.dummy.DummyCache"}}

#: The local-memory cache keeps its entries in one store for each process,
#: so this reads the grants that the default cache of the tests wrote.
_NO_REPLY = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "OPTIONS": {"default_noreply": True},
    }
}


class TestGrants(TestCase):
    """Tests for functions issue_grant and spend_grant"""

    def setUp(self):
        cache.clear()

    def test_a_grant_lasts_the_configured_window(self):
        """Five minutes by default, or the deployment's own window."""
        for configured, expected in ((None, 300), (90, 90), ("120", 120)):
            overrides = {} if configured is None else {"STEP_UP_GRANT_TTL": configured}
            with (
                self.subTest(configured=configured),
                override_settings(**overrides),
                patch("oidc.stepup_grants.cache.add", wraps=cache.add) as cache_add,
            ):
                issue_grant(1, "reveal-key")

                self.assertEqual(cache_add.call_args.args[2], expected)

    def test_a_window_that_is_not_valid_is_the_default(self):
        """A bad setting must not lengthen a grant. The system check reports
        it."""
        for configured in (0, -5, True, 1.5, "five", " 300", "3_00", 10**12, None):
            with (
                self.subTest(configured=configured),
                override_settings(STEP_UP_GRANT_TTL=configured),
            ):
                self.assertEqual(grant_ttl(), 300)

    def test_a_window_longer_than_one_day_is_the_default(self):
        """One day is the longest window. One second more falls back to the
        short default, so a bad setting cannot lengthen a grant."""
        for configured, expected in ((86400, 86400), (86401, 300)):
            with (
                self.subTest(configured=configured),
                override_settings(STEP_UP_GRANT_TTL=configured),
            ):
                self.assertEqual(grant_ttl(), expected)

    def test_a_grant_needs_a_subject_and_an_audience(self):
        """A blank or absent scope is shared by every caller that has none."""
        for subject, audience in ((None, "reveal-key"), (1, ""), (1, "  "), (1, None)):
            with self.subTest(subject=subject, audience=audience):
                with self.assertRaises(ValueError):
                    issue_grant(subject, audience)
        # The key is built from the text of the subject, so None would be
        # "None".
        grant = issue_grant("None", "reveal-key")
        self.assertFalse(spend_grant(None, "reveal-key", grant))
        self.assertTrue(spend_grant("None", "reveal-key", grant))

    def test_a_subject_is_text_an_int_or_a_uuid(self):
        """The key is built from the text of the subject. A user object prints as its
        display name, so two users with one name would share their grants."""

        class User:
            def __init__(self, pk):
                self.pk = pk

            def __str__(self):
                return "Ana"

        for subject in (User(1), 1.0, b"1", ["1"]):
            with self.subTest(subject=subject):
                with self.assertRaises(ValueError):
                    issue_grant(subject, "reveal-key")
        # Without the type rule, str(User(1)) would find this grant.
        grant = issue_grant(str(User(1)), "reveal-key")
        self.assertFalse(spend_grant(User(1), "reveal-key", grant))
        self.assertTrue(spend_grant("Ana", "reveal-key", grant))
        for subject in ("ana", 7, uuid.uuid4()):
            with self.subTest(subject=subject):
                grant = issue_grant(subject, "reveal-key")
                self.assertTrue(spend_grant(subject, "reveal-key", grant))

    def test_a_bool_subject_is_refused(self):
        """``True`` is an int, but it is not a user's key. It prints as
        ``"True"`` and would share grants with that text."""
        for subject in (True, False):
            with self.subTest(subject=subject):
                with self.assertRaises(ValueError):
                    issue_grant(subject, "reveal-key")
        grant = issue_grant("True", "reveal-key")
        self.assertFalse(spend_grant(True, "reveal-key", grant))
        self.assertTrue(spend_grant("True", "reveal-key", grant))

    def test_an_int_subject_too_long_to_write_as_text_is_refused(self):
        """Python refuses to write an int of more than 4300 digits as text.
        Issue refuses it as it refuses any bad scope, and spend returns
        False, as its contract says."""
        with self.assertRaisesMessage(ValueError, "a grant needs"):
            issue_grant(10**5000, "reveal-key")
        self.assertFalse(spend_grant(10**5000, "reveal-key", "x" * 43))
        grant = issue_grant(10**10, "reveal-key")
        self.assertTrue(spend_grant(10**10, "reveal-key", grant))

    def test_an_audience_is_text(self):
        """An application names its action. An int or bytes audience is
        refused, so ``5`` and ``"5"`` cannot name one action by chance."""
        for audience in (5, 5.0, b"reveal-key", ["reveal-key"], True):
            with self.subTest(audience=audience):
                with self.assertRaises(ValueError):
                    issue_grant(1, audience)
        grant = issue_grant(1, "5")
        self.assertFalse(spend_grant(1, 5, grant))
        self.assertTrue(spend_grant(1, "5", grant))

    def test_an_int_subject_and_its_decimal_text_are_one_subject(self):
        """The key is built from the text of the subject. A primary key can
        arrive as an int from the user and as text from the session."""
        for issued, spent in ((7, "7"), ("7", 7)):
            with self.subTest(issued=issued, spent=spent):
                grant = issue_grant(issued, "reveal-key")
                self.assertTrue(spend_grant(spent, "reveal-key", grant))

    def test_an_enum_scope_is_its_value(self):
        """str() gives "Action.REVEAL" for a member of an enum that mixes
        in str, though the member equals "reveal". A grant for the member
        spends as "reveal", and not as another action."""

        class Action(str, enum.Enum):
            REVEAL = "reveal"

        grant = issue_grant(1, Action.REVEAL)
        self.assertFalse(spend_grant(1, "disable", grant))
        self.assertTrue(spend_grant(1, "reveal", grant))

    def test_an_enum_subject_is_its_value(self):
        """A grant issued to a member of an enum that mixes in str spends as
        its value, as the session gives it."""

        class Subject(str, enum.Enum):
            ANA = "ana"

        grant = issue_grant(Subject.ANA, "reveal-key")
        self.assertTrue(spend_grant("ana", "reveal-key", grant))

    def test_an_unreachable_cache_database_spends_nothing(self):
        """The check of the database cache opens a connection. A database
        that is down refuses the grant, rather than failing with a 500."""
        grant = issue_grant(1, "reveal-key")
        with (
            self.assertLogs("oidc", "ERROR"),
            patch(
                "oidc.stepup_grants.cache_is_in_a_transaction",
                side_effect=OperationalError,
            ),
        ):
            self.assertFalse(spend_grant(1, "reveal-key", grant))
        self.assertTrue(spend_grant(1, "reveal-key", grant))

    def test_an_unreachable_cache_spends_nothing(self):
        """The gated action refuses, rather than failing with a 500."""
        grant = issue_grant(1, "reveal-key")
        for method in ("get", "delete"):
            with (
                self.subTest(method=method),
                patch(
                    f"oidc.stepup_grants.cache.{method}", side_effect=ConnectionError
                ),
            ):
                self.assertFalse(spend_grant(1, "reveal-key", grant))
        self.assertTrue(spend_grant(1, "reveal-key", grant))

    def test_an_unreachable_cache_logs_neither_the_key_nor_the_grant(self):
        """The error message can hold the key. The log gives only the error
        type, and no traceback."""
        grant = issue_grant(1, "reveal-key")
        key = _grant_key(1, "reveal-key", grant)
        error = ConnectionError(f"lost the connection to {key} for {grant}")
        with (
            patch("oidc.stepup_grants.cache.get", side_effect=error),
            self.assertLogs("oidc.stepup_grants", "ERROR") as logs,
        ):
            self.assertFalse(spend_grant(1, "reveal-key", grant))

        self.assertEqual(
            logs.output,
            [
                "ERROR:oidc.stepup_grants:step-up: could not spend a grant "
                "(ConnectionError)"
            ],
        )
        self.assertEqual([record.exc_info for record in logs.records], [None])

    @override_settings(
        CACHES={"default": {"BACKEND": "tests.caches.RefusedWriteCache"}}
    )
    def test_a_grant_the_cache_did_not_store_is_not_returned(self):
        """It would fail on its first use, after the user proved a factor."""
        with self.assertRaises(CacheWriteFailed):
            issue_grant(1, "reveal-key")

    @override_settings(CACHES={"default": {"BACKEND": "tests.caches.UnreachableCache"}})
    def test_an_unreachable_cache_is_a_failed_write(self):
        """Callers handle CacheWriteFailed. Any other error is a 500 after the
        user proved a factor."""
        with self.assertRaises(CacheWriteFailed):
            issue_grant(1, "reveal-key")

    def test_a_backend_path_that_is_not_text_issues_and_spends_no_grant(self):
        """The grant functions report a wrong cache backend through their
        usual results, not with another error."""
        grant = issue_grant(1, "reveal-key")
        for backend in (None, False, 1):
            with (
                self.subTest(backend=backend),
                override_settings(CACHES={"default": {"BACKEND": backend}}),
                self.assertLogs(level="ERROR"),
            ):
                with self.assertRaises(CacheWriteFailed):
                    issue_grant(1, "reveal-key")
                self.assertFalse(spend_grant(1, "reveal-key", grant))
        self.assertTrue(spend_grant(1, "reveal-key", grant))

    def test_a_cache_that_confirms_writes_it_does_not_keep_issues_no_grant(self):
        """The dummy cache and default_noreply report success for a write
        that they do not keep. A server such as gunicorn runs no system
        checks, so a system check alone does not stop them."""
        self.assertTrue(spend_grant(1, "reveal-key", issue_grant(1, "reveal-key")))
        for caches in (_DUMMY, _NO_REPLY):
            with (
                self.subTest(caches=caches),
                override_settings(CACHES=caches),
                patch("oidc.utils.cache.add", wraps=cache.add) as add,
                self.assertLogs("oidc.utils", "ERROR"),
            ):
                with self.assertRaises(CacheWriteFailed):
                    issue_grant(1, "reveal-key")
                add.assert_not_called()

    def test_a_cache_that_does_not_wait_for_a_delete_spends_nothing(self):
        """With default_noreply, every delete reports success, so two
        requests could both spend one grant. The grant stays in the shared
        local-memory store, and spends once the option is gone."""
        grant = issue_grant(1, "reveal-key")
        with (
            override_settings(CACHES=_NO_REPLY),
            self.assertLogs("oidc.stepup_grants", "ERROR"),
        ):
            self.assertFalse(spend_grant(1, "reveal-key", grant))
        self.assertTrue(spend_grant(1, "reveal-key", grant))

    def test_a_subject_cannot_move_the_subject_audience_boundary(self):
        """Joined with a colon, subject "1:x" with audience "y" and subject
        "1" with audience "x:y" build the same key. Joined with nothing,
        "ali" with "ce-reveal-key" and "alice" with "-reveal-key" do."""
        for (subject, audience), (other_subject, other_audience) in (
            (("1:x", "y"), ("1", "x:y")),
            (("ali", "ce-reveal-key"), ("alice", "-reveal-key")),
        ):
            with self.subTest(subject=subject, other_subject=other_subject):
                grant = issue_grant(subject, audience)

                self.assertFalse(spend_grant(other_subject, other_audience, grant))
                self.assertTrue(spend_grant(subject, audience, grant))

    def test_a_grant_spends_only_once(self):
        """The proof authorises one action. Reusable, it would let a single
        prompt stand in for every later one."""
        grant = issue_grant(1, "reveal-key")

        self.assertTrue(spend_grant(1, "reveal-key", grant))
        self.assertFalse(spend_grant(1, "reveal-key", grant))

    def test_two_racing_spenders_cannot_both_win(self):
        """Single-use has to hold under concurrency, not just in sequence.

        spend_grant makes cache.delete its check, so the race is between two
        deletes. The interleaving is forced rather than raced: the hook drops a
        competing spend in just before the first delete resolves. Only one of
        the two deletes can remove the key, so exactly one spend returns True.
        Ignoring the delete's result would let both read the grant as present
        and both win.
        """
        grant = issue_grant(1, "reveal-key")
        competitor = []
        entered = []
        real_delete = cache.delete

        def let_a_competitor_in(key, *args, **kwargs):
            if not entered:
                # Flag first: the competing spend goes through this same hook.
                entered.append(True)
                competitor.append(spend_grant(1, "reveal-key", grant))
            return real_delete(key, *args, **kwargs)

        with patch.object(cache, "delete", side_effect=let_a_competitor_in):
            first = spend_grant(1, "reveal-key", grant)

        self.assertTrue(entered, "delete hook never fired; the race was not exercised")
        self.assertEqual(sum([first, *competitor]), 1)

    def test_a_grant_is_scoped_to_its_audience(self):
        """Unscoped, a proof collected to view recovery codes would switch
        two-factor off instead."""
        grant = issue_grant(1, "reveal-key")

        self.assertFalse(spend_grant(1, "disable-2fa", grant))

    def test_a_grant_is_scoped_to_its_subject(self):
        """Otherwise anyone who obtains the string can spend it."""
        grant = issue_grant(1, "reveal-key")

        self.assertFalse(spend_grant(2, "reveal-key", grant))

    def test_an_expired_grant_never_spends(self):
        """Database, file and local-memory caches delete an expired key and
        report success, so the delete alone would spend it. The stored
        deadline has passed while the cache still holds the record."""
        grant = issue_grant(1, "reveal-key")
        key = _grant_key(1, "reveal-key", grant)
        cache.set(key, {"expires_at": time.time() - 1}, 300)
        self.assertIsNotNone(cache.get(key))

        self.assertFalse(spend_grant(1, "reveal-key", grant))
        self.assertIsNone(cache.get(key))

    def test_a_grant_that_expires_after_the_read_never_spends(self):
        """The same backends acknowledge the delete of an entry that expired
        between the read and the delete."""
        grant = issue_grant(1, "reveal-key")
        clock = patch("time.time", return_value=time.time() + grant_ttl() + 1)
        self.addCleanup(clock.stop)
        acknowledged = []
        real_delete = cache.delete

        def delete_after_the_deadline(key, *args, **kwargs):
            clock.start()
            acknowledged.append(real_delete(key, *args, **kwargs))
            return acknowledged[-1]

        with patch.object(cache, "delete", side_effect=delete_after_the_deadline):
            spent = spend_grant(1, "reveal-key", grant)

        self.assertEqual(acknowledged, [True])
        self.assertFalse(spent)

    def test_a_grant_stored_without_a_deadline_never_spends(self):
        """A record with no expiry cannot show that it is still valid."""
        grant = issue_grant(1, "reveal-key")
        cache.set(_grant_key(1, "reveal-key", grant), True, 300)

        self.assertFalse(spend_grant(1, "reveal-key", grant))

    @override_settings(
        CACHES={"default": {"BACKEND": "tests.caches.MemcachedKeyRulesCache"}}
    )
    def test_a_long_subject_still_gets_a_grant(self):
        """Memcached refuses keys over 250 characters, and an email address
        can be longer than that."""
        subject = f"{'a' * 300}@example.org"
        grant = issue_grant(subject, "reveal-key")

        self.assertLessEqual(len(_grant_key(subject, "reveal-key", grant)), 250)
        self.assertTrue(spend_grant(subject, "reveal-key", grant))

    def test_a_malformed_grant_is_refused_before_the_cache(self):
        """The grant comes from the request, so a value that is not a grant
        costs no cache lookup."""
        good = issue_grant(1, "reveal-key")
        with patch("oidc.stepup_grants.cache.get") as cache_get:
            for grant in ("a b", "x" * 300, "\n" * 43, 12345):
                with self.subTest(grant=grant):
                    self.assertFalse(spend_grant(1, "reveal-key", grant))
        cache_get.assert_not_called()
        self.assertTrue(spend_grant(1, "reveal-key", good))

    def test_an_empty_grant_never_spends(self):
        """An empty or missing grant matches nothing."""
        self.assertFalse(spend_grant(1, "reveal-key", ""))
        self.assertFalse(spend_grant(1, "reveal-key", None))

    def test_grants_are_not_guessable(self):
        """Short grants would be brute-forceable within the TTL."""
        self.assertGreaterEqual(len(issue_grant(1, "reveal-key")), 32)

    def _assert_reports_hide(self, frames, grant):
        """``grant`` is a local of the first frame, and no frame's report
        shows it."""
        self.assertEqual(frames[0].f_locals["grant"], grant)
        self.assertIn("grant", reported_locals(frames[0]))
        for frame in frames:
            self.assertNotIn(grant, str(reported_locals(frame)))

    def test_an_error_report_from_issue_grant_hides_the_grant(self):
        """The cache refuses the grant after it is minted."""
        with patch("oidc.stepup_grants.cache.add", return_value=False):
            frames = escaped_frames(
                lambda: issue_grant(1, "reveal-key"), CacheWriteFailed, "issue_grant"
            )

        self.assertGreaterEqual(len(frames[0].f_locals["grant"]), 32)
        self._assert_reports_hide(frames, frames[0].f_locals["grant"])

    def test_an_error_report_from_spend_grant_hides_the_grant(self):
        """An error that escapes it, here from the expiry check."""
        grant = issue_grant(1, "reveal-key")
        with patch("oidc.stepup_grants.has_passed", side_effect=RuntimeError):
            frames = escaped_frames(
                lambda: spend_grant(1, "reveal-key", grant), RuntimeError, "spend_grant"
            )

        self._assert_reports_hide(frames, grant)


@needs_test_redis
class TestGrantsOnRedis(TestCase):
    """Single use and expiry on a cache that other processes share."""

    def setUp(self):
        use_test_redis(self)

    test_a_grant_spends_only_once = TestGrants.test_a_grant_spends_only_once
    test_two_racing_spenders_cannot_both_win = (
        TestGrants.test_two_racing_spenders_cannot_both_win
    )
    test_an_expired_grant_never_spends = TestGrants.test_an_expired_grant_never_spends


@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.db.DatabaseCache",
            "LOCATION": "oidc_test_cache",
        }
    }
)
class TestGrantsInDatabaseCache(TransactionTestCase):
    """Tests for function spend_grant with Django's database cache"""

    def setUp(self):
        call_command("createcachetable", verbosity=0)

    def test_a_grant_spends_outside_a_transaction(self):
        """The database cache commits each delete at once."""
        grant = issue_grant(1, "reveal-key")

        self.assertTrue(spend_grant(1, "reveal-key", grant))

    def test_a_grant_never_spends_inside_a_transaction(self):
        """A rollback, such as of a view under ``ATOMIC_REQUESTS``, would
        bring back the deleted grant, and the action could run again."""
        grant = issue_grant(1, "reveal-key")

        with self.assertLogs("oidc", "ERROR"), transaction.atomic():
            spent = spend_grant(1, "reveal-key", grant)

        self.assertFalse(spent)
        self.assertTrue(spend_grant(1, "reveal-key", grant))
