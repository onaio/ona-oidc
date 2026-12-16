"""Where an identity provider returns after a step-up.

A mixin rather than a ready-made viewset, because applications act on a proven
factor differently. One mints a scoped grant, another sets a flag or writes an
audit record. The mixin checks that the token is fresh, strong enough and
describes the signed-in user, then hands the claims to the application.
"""

import logging
from typing import Any, Optional, Tuple

from django.conf import settings
from django.http import HttpResponse
from django.utils.cache import add_never_cache_headers
from django.views.decorators.debug import sensitive_variables

from oidc.stepup import (
    find_step_up_auth_server,
    redeem_step_up,
    render_step_up_popup,
    step_up_config,
    step_up_state_auth_server,
    verify_assurance,
)
from oidc.stepup_rules import origin_of
from oidc.stepup_subject import subject_binding, verify_email_verified, verify_subject
from oidc.utils import CacheWriteFailed

logger = logging.getLogger(__name__)

_STATE_UNREADABLE = object()


class StepUpCallbackMixin:
    """Redeem, verify, and hand the verified claims to the application.

    Implement :meth:`verify_step_up_context` to bind the stored context to the
    session that started the flow. Without it, every callback refuses with
    ``state_unbound``. Implement :meth:`on_step_up_verified` to act on
    success. Override :meth:`expected_subject` if the value that identifies
    the caller is not on ``request.user``.
    """

    #: The origin the popup posts its result to. When it is None,
    #: ``STEP_UP_POPUP_ORIGIN`` is read. Neither has a default. Only an http
    #: or https URL that :func:`oidc.stepup_rules.is_http_url` accepts is
    #: used, and only its origin, so a deployment cannot leave it open with
    #: "*".
    step_up_popup_origin = None

    def verify_step_up_context(self, request, context: dict) -> Optional[str]:
        """Check what the application put in the state.

        Returns None to accept, or a refusal reason. Any other value, such
        as ``False``, refuses with ``state_unbound``.

        Runs before the state is used up and before the code exchange. A
        refusal leaves the flow open for the session that started it, and a
        state belonging to someone else is reported as such rather than as a
        subject mismatch.

        The default refuses. An unbound state lets one user finish a flow,
        and act on its context, that another user started. Override this to
        compare what the start endpoint stored in the context with
        ``request``.
        """
        logger.warning(
            "step-up: override verify_step_up_context on %s",
            type(self).__name__,
        )
        return "state_unbound"

    def on_step_up_verified(self, request, claims: dict, context: dict) -> Any:
        """What a proven factor entitles the caller to. Application-defined.

        :meth:`step_up_popup_response` sends a non-empty string result to the
        opener as ``grant``. It sends any other result as ``verified`` alone.

        Raise :class:`oidc.utils.CacheWriteFailed` when the result cannot be
        stored, as :func:`oidc.stepup_grants.issue_grant` does. The callback
        then refuses with ``storage_failed``.

        Without an override, :meth:`complete_step_up` refuses with
        ``step_up_unavailable`` before it reads the state.
        """
        raise NotImplementedError

    def expected_subject(self, request, claims: dict, config: dict) -> Any:
        """The value the token's subject claim must match.

        ``config`` is the completing server's ``STEP_UP`` block. Defaults to
        the user attribute :func:`oidc.stepup_subject.subject_binding` names for it.

        Read the value from the server side, for example the user record.
        Never derive it from ``claims``. A value such as ``claims["email"]``
        always matches the token, and the subject check then accepts any
        account. A field that is not text names no value, so the check
        refuses with ``subject_unverifiable``.

        With a list of ``ISSUER`` entries, or with separate auth-server
        entries, a ``sub`` or ``oid`` is unique only within its issuer. An
        override can then compare the verified ``claims["iss"]`` with the
        issuer stored for the user, and return ``None`` when they differ.
        That compares a claim; it does not take the expected value from one.
        """
        _claim, field = subject_binding(config)
        return getattr(request.user, field, None) if isinstance(field, str) else None

    def step_up_auth_server(self, request) -> str:
        """The auth server to complete against when the caller and the state
        do not name one.

        The default is the first server with a ``STEP_UP`` block, or ``""``
        when there is none. It does not read ``request``. Override it to
        select a server from ``request``. A state from
        :func:`oidc.stepup.build_step_up_url` names its server, and that
        server comes first. To force a server, pass ``auth_server`` to
        :meth:`complete_step_up`.
        """
        return find_step_up_auth_server() or ""

    def _popup_origin(self) -> Tuple[Any, str]:
        """``(origin, source)``, where ``source`` names where it was read."""
        if self.step_up_popup_origin is not None:
            return self.step_up_popup_origin, "step_up_popup_origin"
        return getattr(settings, "STEP_UP_POPUP_ORIGIN", ""), "STEP_UP_POPUP_ORIGIN"

    @sensitive_variables()
    def complete_step_up(
        self, request, code: str, state: str, auth_server: Optional[str] = None
    ) -> Tuple[Any, Optional[str]]:
        """``(result, reason)``, where ``result`` is what ``on_step_up_verified``
        returns."""
        if type(self).on_step_up_verified is StepUpCallbackMixin.on_step_up_verified:
            logger.error(
                "step-up: override on_step_up_verified on %s", type(self).__name__
            )
            return None, "step_up_unavailable"
        if auth_server is None:
            stashed = step_up_state_auth_server(state, unreadable=_STATE_UNREADABLE)
            if stashed is _STATE_UNREADABLE:
                return None, "storage_failed"
            auth_server = stashed or self.step_up_auth_server(request)
        if not auth_server:
            logger.warning("step-up: no auth server to complete against")
            return None, "step_up_unavailable"

        claims, context, reason = redeem_step_up(
            auth_server,
            code,
            state,
            check_context=lambda stored: self.verify_step_up_context(request, stored),
        )
        if claims is None:
            return None, reason

        config = step_up_config(auth_server)
        expected = self.expected_subject(request, claims, config)

        # redeem_step_up checked auth_time. The subject check comes before the
        # email and the assurance level. Only the token tells who completed the
        # flow. Without this check, a sign-in as another user counts for the
        # caller.
        satisfied, reason = verify_subject(claims, expected, config)
        if not satisfied:
            return None, reason

        satisfied, reason = verify_email_verified(auth_server, claims, expected, config)
        if not satisfied:
            return None, reason

        satisfied, reason = verify_assurance(claims, config)
        if not satisfied:
            return None, reason

        try:
            return self.on_step_up_verified(request, claims, context), None
        except CacheWriteFailed:
            logger.error("step-up: the cache did not store the result")
            return None, "storage_failed"

    @sensitive_variables()
    def step_up_popup_callback(
        self, request, code: str, state: str, auth_server: Optional[str] = None
    ) -> HttpResponse:
        """Complete the step-up and answer with the popup page.

        When the popup origin is not usable, the page cannot post the result.
        This method then answers with a server error before it reads the
        state. The state stays unused and no hook runs.
        """
        origin, source = self._popup_origin()
        if origin_of(origin) is None:
            return self._popup_origin_unusable(source)
        result, reason = self.complete_step_up(request, code, state, auth_server)
        return self.step_up_popup_response(
            result, reason, request=request, origin=origin
        )

    @sensitive_variables()
    def step_up_popup_response(
        self, result, reason: Optional[str] = None, request=None, origin=None
    ):
        """A page that hands the result back to the opener, the page that
        opens the popup.

        ``request`` supplies the Content-Security-Policy nonce. It defaults
        to ``self.request``, for a class-based view.

        ``origin`` is the origin to post to. When it is None, it is read as
        :meth:`step_up_popup_callback` reads it.

        Sent with ``Cross-Origin-Opener-Policy: unsafe-none``. Django's default
        ``same-origin`` cuts the popup off from an opener that does not send
        the same policy, and ``window.opener`` is then null.

        This header cannot restore a connection that the opener cut. The
        opener must also send a compatible policy, for
        example ``same-origin-allow-popups`` when the provider sends
        ``unsafe-none``. With Django's default ``same-origin`` on that page,
        the popup can lose its opener when it goes to the provider, and the
        result does not arrive.

        Sent with :func:`django.utils.cache.add_never_cache_headers`. Django's
        cache middleware stores a page marked only ``no-store``, and a replay
        of the callback URL would then get the result again.
        """
        source = "origin"
        if origin is None:
            origin, source = self._popup_origin()
        request = request or getattr(self, "request", None)
        html = render_step_up_popup(
            origin,
            grant=result,
            reason=reason,
            nonce=getattr(request, "csp_nonce", None),
        )
        if not html:
            return self._popup_origin_unusable(source)
        response = HttpResponse(html, content_type="text/html")
        response["Cross-Origin-Opener-Policy"] = "unsafe-none"
        add_never_cache_headers(response)
        return response

    @staticmethod
    def _popup_origin_unusable(source: str) -> HttpResponse:
        """A page with status 500 that holds no result. The log names
        ``source``, where the bad origin was read."""
        logger.error(
            "step-up: %s is not a usable http or https origin; cannot return the "
            "result to the opener",
            source,
        )
        response = HttpResponse(
            "<!doctype html><title>Verification</title>"
            "<p>This server is not configured to complete verification.</p>",
            content_type="text/html",
            status=500,
        )
        add_never_cache_headers(response)
        return response
