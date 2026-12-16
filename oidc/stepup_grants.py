"""Single-use proof that someone showed a stronger factor a moment ago.

A step-up ends at a callback, but the action it authorises arrives on a later
request. A grant carries the proof across that gap. Each grant works once, for
one subject and one audience, and expires.

The subject is a stable key for the caller, because this module does not know
the user model. Pass the user's primary key: text, an int or a UUID. An int
subject and its decimal text are the same subject, so ``7`` and ``"7"`` share
their grants. The audience is the application's own name for what was proved,
as text.

Grants are optional. An application can instead act on the verified claims
the callback mixin hands over, for example by setting a session flag.
"""

import hashlib
import json
import logging
import time
import uuid
from typing import Any, Optional

from django.conf import settings
from django.core.cache import cache
from django.views.decorators.debug import sensitive_variables

from oidc.utils import (
    add_to_cache,
    cache_is_in_a_transaction,
    cache_problems,
    has_passed,
    is_token,
    new_token,
    parse_bounded_int,
    plain_text,
)

#: Long enough to fill in the next form, short enough that a grant left behind
#: on a shared machine is worthless. Set ``STEP_UP_GRANT_TTL`` to change it,
#: because the right window depends on what the gated action is.
DEFAULT_GRANT_TTL = 5 * 60

#: The most a grant may last. A longer grant defeats a step-up that asks for a
#: fresh factor.
MAX_GRANT_TTL = 24 * 60 * 60

_GRANT_PREFIX = "oidc:step-up-grant:"

logger = logging.getLogger(__name__)


def grant_ttl() -> int:
    """``STEP_UP_GRANT_TTL``, or the default when it is not valid.

    The default is the short window, so a bad setting cannot lengthen a grant.
    A check of the step-up settings can report the bad setting.
    """
    configured = getattr(settings, "STEP_UP_GRANT_TTL", DEFAULT_GRANT_TTL)
    return parse_bounded_int(configured, MAX_GRANT_TTL) or DEFAULT_GRANT_TTL


#: A user object prints as its display name, which two users can share.
_SUBJECT_TYPES = (str, int, uuid.UUID)


def _scope_is_valid(subject: Any, audience: Any) -> bool:
    """A blank or absent scope is shared by every caller that has none. The
    audience is text, so ``5`` and ``"5"`` cannot name one action by chance.
    A member of an enum that mixes in ``str`` is text, read as its value."""
    if isinstance(subject, bool) or not isinstance(subject, _SUBJECT_TYPES):
        return False
    if not isinstance(audience, str):
        return False
    try:
        return all(plain_text(value).strip() for value in (subject, audience))
    except ValueError:
        # An int past Python's limit on digits cannot be written as text.
        return False


def _grant_key(subject: Any, audience: str, grant: str) -> str:
    """A fixed-length key, because Memcached refuses keys over 250 characters.

    The parts are JSON-encoded before the hash, so no subject can move the
    boundary to the audience and resolve a grant under another scope.
    """
    parts = json.dumps([plain_text(subject), plain_text(audience), grant])
    return f"{_GRANT_PREFIX}{hashlib.sha256(parts.encode()).hexdigest()}"


# Hides the grant from error reports, here and in the functions it calls.
@sensitive_variables()
def issue_grant(subject: Any, audience: str) -> str:
    """Mint a grant valid only for ``audience``, and only for ``subject``.

    An unscoped grant is spendable on any guarded action, so a proof collected
    to view recovery codes could switch two-factor off instead. A grant not
    bound to whoever earned it is spendable by anyone who obtains the string.

    :raises ValueError: when ``subject`` or ``audience`` is absent or blank,
        when ``subject`` is not text, an int or a UUID, or when ``audience``
        is not text.
    :raises oidc.utils.CacheWriteFailed: when the cache does not store the
        grant, cannot be reached, or is a cache that
        :func:`oidc.utils.cache_problems` refuses. A grant that is not stored
        fails on its first use.
    """
    if not _scope_is_valid(subject, audience):
        raise ValueError("a grant needs a subject and an audience")
    grant = new_token()
    ttl = grant_ttl()
    add_to_cache(
        _grant_key(subject, audience, grant),
        {"expires_at": time.time() + ttl},
        ttl,
        "step-up grant",
    )
    return grant


@sensitive_variables()
def spend_grant(subject: Any, audience: str, grant: Optional[str]) -> bool:
    """Redeem a grant, once.

    False when the grant is absent, malformed, expired, already spent, or
    minted for another subject or audience, when ``subject`` is not text, an
    int or a UUID, when ``audience`` is not text, when the cache cannot be
    reached, when :func:`oidc.utils.cache_problems` refuses the cache, and
    when the database cache is not in autocommit mode.

    The delete is what makes the grant single-use. ``cache.delete`` reports
    whether it removed anything, so of two requests racing on one grant
    exactly one gets True. The stored expiry is checked after the delete,
    because some caches acknowledge the delete of an expired key.
    """
    if not is_token(grant) or not _scope_is_valid(subject, audience):
        return False
    problems = cache_problems()
    if problems:
        logger.error("step-up: could not spend a grant: %s", problems[0])
        return False
    key = _grant_key(subject, audience, grant)
    try:
        if cache_is_in_a_transaction():
            logger.error(
                "step-up: could not spend a grant: the database cache is not in "
                "autocommit mode"
            )
            return False
        record = cache.get(key)
        if record is None or not cache.delete(key):
            return False
    except Exception as error:  # pylint: disable=broad-exception-caught
        # Only the type, because the message can contain the key.
        logger.error("step-up: could not spend a grant (%s)", type(error).__name__)
        return False
    return isinstance(record, dict) and not has_passed(record.get("expires_at"))
