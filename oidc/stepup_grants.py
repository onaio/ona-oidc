"""Single-use proof that someone showed a stronger factor a moment ago.

A step-up ends at a callback, but the action it authorises arrives on a later
request. A grant carries the proof across that gap. Each grant works once, for
one subject and one audience, and expires.

The subject is any stable key the application has for the caller, because this
module does not know the user model. The audience is the application's own
name for what was proved.

Grants are optional. An application can instead act on the verified claims
the callback mixin hands over, for example by setting a session flag.
"""

import hashlib
import json
from typing import Any, Optional

from django.conf import settings
from django.core.cache import cache

from oidc.utils import CacheWriteFailed, is_token, new_token

#: Long enough to fill in the next form, short enough that a grant left behind
#: on a shared machine is worthless. Set ``STEP_UP_GRANT_TTL`` to change it,
#: because the right window depends on what the gated action is.
DEFAULT_GRANT_TTL = 5 * 60

_GRANT_PREFIX = "oidc:step-up-grant:"


def grant_ttl() -> int:
    return int(getattr(settings, "STEP_UP_GRANT_TTL", DEFAULT_GRANT_TTL))


def _grant_key(subject: Any, audience: str, grant: str) -> str:
    """A fixed-length key, because Memcached refuses keys over 250 characters.

    The parts are JSON-encoded before the hash, so no subject can move the
    boundary to the audience and resolve a grant under another scope.
    """
    parts = json.dumps([str(subject), str(audience), grant])
    return f"{_GRANT_PREFIX}{hashlib.sha256(parts.encode()).hexdigest()}"


def issue_grant(subject: Any, audience: str) -> str:
    """Mint a grant valid only for ``audience``, and only for ``subject``.

    An unscoped grant is spendable on any guarded action, so a proof collected
    to view recovery codes could switch two-factor off instead. A grant not
    bound to whoever earned it is spendable by anyone who obtains the string.

    :raises CacheWriteFailed: when the cache does not store the grant. A
        grant that is not stored fails on its first use.
    """
    grant = new_token()
    if not cache.add(_grant_key(subject, audience, grant), True, grant_ttl()):
        raise CacheWriteFailed("the cache did not store the step-up grant")
    return grant


def spend_grant(subject: Any, audience: str, grant: Optional[str]) -> bool:
    """Redeem a grant, once.

    False when the grant is absent, malformed, expired, already spent, or
    minted for another subject or audience.

    The read enforces expiry. Django's database, file and local-memory caches
    all delete an expired key and report success. The delete is what makes
    the grant single-use. ``cache.delete`` reports whether it removed
    anything, so of two requests racing on one grant exactly one gets True.
    """
    if not is_token(grant):
        return False
    key = _grant_key(subject, audience, grant)
    if cache.get(key) is None:
        return False
    return bool(cache.delete(key))
