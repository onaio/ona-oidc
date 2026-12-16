"""Who proved the factor: the step-up checks that bind a token to the user."""

import logging
import string
import uuid
from collections.abc import Mapping
from typing import Any, Optional, Tuple

from django.conf import settings

from oidc import settings as default_settings
from oidc.client import OpenIDClient
from oidc.stepup_rules import CLIENT_SETTING_ERRORS, is_text
from oidc.utils import email_claim_is_unverified, plain_text, without_blank_emails

logger = logging.getLogger(__name__)


def claim_map_problem() -> Optional[str]:
    """The problem with the claim map that the subject binding reads, or
    None."""
    configured = getattr(settings, "OPENID_CONNECT_VIEWSET_CONFIG", None)
    if configured is None:
        return None
    if not isinstance(configured, Mapping):
        return "OPENID_CONNECT_VIEWSET_CONFIG must be a dict"
    mapping = configured.get("MAP_CLAIM_TO_MODEL")
    if mapping is not None and not isinstance(mapping, Mapping):
        return "OPENID_CONNECT_VIEWSET_CONFIG['MAP_CLAIM_TO_MODEL'] must be a dict"
    return None


def _claim_map() -> Mapping:
    """``MAP_CLAIM_TO_MODEL``, or the default when it is unset."""
    configured = getattr(settings, "OPENID_CONNECT_VIEWSET_CONFIG", None) or {}
    defaults = getattr(default_settings, "OPENID_CONNECT_VIEWSET_CONFIG", {})
    if not isinstance(configured, Mapping):
        configured = {}
    mapping = {**defaults, **configured}.get("MAP_CLAIM_TO_MODEL") or {}
    return mapping if isinstance(mapping, Mapping) else {}


def subject_binding(
    config: Optional[Mapping] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """``(claim, user_field)`` step-up should compare to identify the user.

    Defaults to the email field, because login finds the account by email.
    The claim is the last one that ``MAP_CLAIM_TO_MODEL`` maps onto the
    field. When ``email`` and ``emails`` both map onto it, ``email`` is
    read, and it falls back to ``emails``. When ``email`` maps onto another
    field and ``emails`` is unmapped, ``emails`` is read, as login reads
    it. Login keeps the value of the
    mapped claim that comes last in the token, so with more than one such
    claim, set ``SUBJECT_CLAIM``. A
    username is not safe to default to: login rewrites it, lets
    the user pick another on a clash, and an identity provider may let anyone
    choose theirs.

    An address binding is only as safe as the application's control over
    address changes. A session that can set the account's email to an address the
    attacker holds at the provider then passes step-up with the attacker's own
    factor, so changing the email must itself require a step-up.

    ``SUBJECT_CLAIM`` and ``SUBJECT_FIELD`` on the STEP_UP block override this.
    Given only one of them, the other is found through ``MAP_CLAIM_TO_MODEL``.
    ``None`` and ``""`` mean unset.

    This gives ``(None, None)``, which no token matches, when either is
    set but is not text, or when one of them must be found and
    :func:`claim_map_problem` reports the claim map. A fallback binding
    could match a token that the configured binding refuses. The settings
    can change after a flow starts, and :mod:`oidc.stepup_settings` reports
    such a value.
    """
    config = config or {}
    configured = (config.get("SUBJECT_CLAIM"), config.get("SUBJECT_FIELD"))
    if any(value not in (None, "") and not is_text(value) for value in configured):
        return None, None
    claim, field = (value or None for value in configured)
    if not (claim and field) and claim_map_problem():
        return None, None
    mapping = _claim_map()
    if claim and not field:
        # Login reads an unmapped ``emails`` list into the email field.
        field = mapping.get(claim, "email" if claim == "emails" else claim)
    if not claim:
        field = field or "email"
        mapped = [c for c, f in mapping.items() if f == field]
        # ``email`` falls back to ``emails``, but not the other way round, so
        # it serves providers that send either one.
        if "email" in mapped:
            mapped = [c for c in mapped if c != "emails"]
        email_is_remapped = "email" in mapping and not mapped
        if field == "email" and email_is_remapped and "emails" not in mapping:
            # Login then looks the account up with the ``emails`` list.
            mapped = ["emails"]
        claim = mapped[-1] if mapped else field
    return claim, field


def verify_subject(claims: dict, expected: Any, config: dict) -> Tuple[bool, str]:
    """``(satisfied, reason)`` for whether the token describes ``expected``.

    :func:`verify_assurance` checks that a factor was proved. This checks who
    proved it. Without it, signing in as anybody satisfies a step-up, because
    nothing else ties the token to the caller.

    ``expected`` is a plain value the caller reads off its own user record,
    because this module does not know the user model. The match uses a
    configured claim rather than ``sub`` because applications that resolve
    accounts by username or email store no provider subject to compare.

    Only the ID token is read. A provider that releases the claim only from
    its UserInfo endpoint must be configured to put it in the ID token.
    """
    claim, field = subject_binding(config)
    presented = _presented(claims, claim)
    if isinstance(expected, uuid.UUID):
        # Only the canonical text matches. Another spelling that uuid.UUID
        # reads, such as upper case, is a different value of the claim.
        candidates = {value for value in presented if _is_uuid_text(value)}
        wanted = str(expected)
    else:
        is_email = compares_an_address(claim, field)
        candidates = {_comparable(value, is_email) for value in presented} - {None}
        wanted = _comparable(expected, is_email)

    # Fail closed when either side is absent. A provider that omits the claim,
    # or a record with no value, must not count as a match.
    if not candidates or wanted is None:
        logger.warning("step-up: cannot bind the token to a user (%r claim)", claim)
        return False, "subject_unverifiable"

    if wanted not in candidates:
        logger.warning(
            "step-up: token subject is not the signed-in user (%r claim)", claim
        )
        return False, "subject_mismatch"
    return True, ""


#: Opaque identifiers that can be read into the email field. They stay
#: case-sensitive there.
OPAQUE_CLAIMS = ("sub", "oid")


def is_email_field(field: Any) -> bool:
    """Whether ``field`` is the ``email`` field, which login reads and looks
    up as an address. Login ignores the user model's ``EMAIL_FIELD``."""
    return field == "email"


def compares_an_address(claim: str, field: str) -> bool:
    """Whether the binding compares an email address, which login looks up
    with ``email__iexact``. That is so for ``email`` and ``emails``, and for
    another claim read into the email field of the user model, such as
    ``upn``. ``sub`` and ``oid`` are opaque, so they match exactly."""
    if claim in ("email", "emails"):
        return True
    if claim in OPAQUE_CLAIMS:
        return False
    return is_email_field(field)


def _presented(claims: dict, claim: str) -> list:
    """The values of ``claim`` that can name the user.

    Blank addresses are dropped as login drops them, and ``email`` falls back
    to ``emails`` as login does, for providers that send only the list. Only the ``emails`` list names the user if any member
    does. A list in another claim, such as a multivalued attribute, names
    nobody.
    """
    if claim in ("email", "emails"):
        cleaned = without_blank_emails(claims)
        if claim == "email" and "email" in cleaned:
            return [cleaned["email"]]
        return cleaned.get("emails", [])
    value = claims.get(claim)
    return [] if isinstance(value, (list, tuple)) else [value]


def _is_uuid_text(value: Any) -> bool:
    """Whether ``value`` is text that ``uuid.UUID`` reads. Other values
    cannot name a user that a UUIDField identifies."""
    if not isinstance(value, str):
        return False
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


#: Folds ASCII letters only. ``str.lower`` also maps a letter such as the
#: Kelvin sign U+212A to ``k``, but ``email__iexact`` on PostgreSQL does not.
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _comparable(value: Any, is_email: bool) -> Optional[str]:
    """``value`` as text to compare, or None when it cannot name a user.

    Only the ASCII letters of an email address are lowercased, because login
    looks it up without regard to case. :func:`compares_an_address` tells which
    bindings compare an address. Login does not trim an address, so this
    does not trim it. Other identifiers, such as ``sub``, can be
    case-sensitive, so they must match exactly.
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    try:
        text = plain_text(value)
    except ValueError:
        # An int of more than 4300 digits has no text form.
        return None
    if not text.strip():
        return None
    return text.translate(_ASCII_LOWER) if is_email else text


def verify_email_verified(
    auth_server: str, claims: dict, expected: Any, config: Optional[Mapping] = None
) -> Tuple[bool, str]:
    """``(satisfied, reason)`` for whether an address binding can be trusted.

    ``expected`` is the value given to :func:`verify_subject`. For a
    binding that compares an address, by default ``expected`` must be the
    token's ``email`` claim, and ``email_verified`` must be true. Such a
    binding is ``email``, ``emails``, or another claim read into the email
    field, such as ``upn``. ``email_verified`` covers only the ``email``
    claim, so an address that matched through the ``emails`` list or
    another claim is refused unless it is that claim. Otherwise an identity
    that holds the user's address unverified would pass
    :func:`verify_subject` with its own factor.

    Set ``REQUIRE_VERIFIED_EMAIL`` to ``False`` in the STEP_UP block only for
    a provider that proves address ownership in a different way. The
    server's ``CHECK_EMAIL_VERIFIED`` and
    ``REQUIRE_VERIFIED_EMAIL`` then apply. When they check, this refuses a
    token whose ``email_verified`` covers an address other than
    ``expected``. A token with no ``email_verified`` passes unless the server
    sets ``REQUIRE_VERIFIED_EMAIL``.

    For ``sub`` or ``oid`` read into the email field, only the server
    settings apply, as login applies them. A binding to another field
    passes.

    When the server settings apply and ``OpenIDClient`` cannot read them,
    this refuses with ``client_unconfigured``. The rules in
    :mod:`oidc.stepup_settings` report such settings.

    ``config`` None is the same as ``{}``, as for :func:`verify_subject`.
    """
    config = config or {}
    claim, field = subject_binding(config)
    by_address = compares_an_address(claim, field)
    if not by_address and not is_email_field(field):
        return True, ""
    if by_address and config.get("REQUIRE_VERIFIED_EMAIL") is not False:
        matched_email = _is_the_email_claim(claims, expected)
        unverified = not matched_email or email_claim_is_unverified(claims, True)
    else:
        try:
            client = OpenIDClient(auth_server)
        except CLIENT_SETTING_ERRORS as error:
            logger.error(
                "step-up: OpenIDClient cannot read the settings of %r (%s)",
                auth_server,
                type(error).__name__,
            )
            return False, "client_unconfigured"
        unverified = _login_refuses(client, claims)
        if by_address and client.check_email_verified:
            # The flag covers an address other than the one that matched.
            unverified = unverified or (
                "email_verified" in claims and not _is_the_email_claim(claims, expected)
            )
    if unverified:
        logger.warning(
            "step-up: the address that matched is not verified by %r", auth_server
        )
        return False, "email_unverified"
    return True, ""


def _login_refuses(client: OpenIDClient, claims: dict) -> bool:
    """Whether login refuses ``claims`` for an address in the email field."""
    return client.check_email_verified and email_claim_is_unverified(
        claims, client.require_verified_email
    )


def _is_the_email_claim(claims: dict, expected: Any) -> bool:
    """Whether ``expected`` is the address in the token's ``email`` claim."""
    address = _comparable(without_blank_emails(claims).get("email"), True)
    return address is not None and address == _comparable(expected, True)
