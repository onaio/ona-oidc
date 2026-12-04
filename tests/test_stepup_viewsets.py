"""Tests for module oidc.stepup_viewsets"""

import re
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.core.cache import cache
from django.middleware.cache import CacheMiddleware
from django.test import RequestFactory, TestCase
from django.test.utils import override_settings
from django.views.debug import SafeExceptionReporterFilter
from django.views.decorators.debug import sensitive_variables

from oidc import stepup
from oidc.stepup import build_step_up_url, step_up_state_auth_server
from oidc.stepup_grants import spend_grant
from oidc.utils import CacheWriteFailed, new_token
from tests import readme_views
from tests.error_reports import escaped_frames, reported_locals
from tests.readme_views import StepUpCallback, start_step_up
from tests.stepup_fixtures import (
    BY_USERNAME,
    KEYCLOAK,
    README_PATH,
    SERVERS,
    flow_nonce,
)

#: What django.utils.cache.add_never_cache_headers sends.
NEVER_CACHE = {"no-cache", "no-store", "must-revalidate", "private", "max-age=0"}


def cache_directives(response):
    return {part.strip() for part in response["Cache-Control"].split(",")}


BY_EMAILS = {
    **KEYCLOAK,
    "STEP_UP": {**KEYCLOAK["STEP_UP"], "SUBJECT_CLAIM": "emails"},
}


@override_settings(OPENID_CONNECT_AUTH_SERVERS=SERVERS)
class TestStepUpCallbackMixin(TestCase):
    """Each case proves one wire is connected, and short-circuits on failure.

    The verifiers themselves are covered in tests/test_stepup_*.py. What is
    asserted here is that the mixin calls them, in the right order, and does
    not reach the application when one refuses.
    """

    def setUp(self):
        cache.clear()

    def _view(self, context_reason=None):
        from oidc.stepup_viewsets import StepUpCallbackMixin

        class View(StepUpCallbackMixin):
            def verify_step_up_context(self, request, context):
                return context_reason

            def on_step_up_verified(self, request, claims, context):
                return f"granted:{context.get('audience')}"

        return View()

    def _complete(
        self, view, claims, state, auth_server="kc", method="complete_step_up"
    ):
        # verify_step_up_context is overridden above, so the request is read
        # only for its user.
        request = SimpleNamespace(
            user=SimpleNamespace(email="ana@example.org", username="ana")
        )
        with (
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
                return_value={"id_token": "t"},
            ),
            patch(
                "oidc.stepup.OpenIDClient.verify_and_decode_id_token",
                return_value={"nonce": flow_nonce(state), **claims},
            ),
        ):
            return getattr(view, method)(request, "code", state, auth_server)

    @staticmethod
    def _fresh(**claims):
        return {"auth_time": time.time(), "email_verified": True, **claims}

    def test_a_satisfying_token_reaches_the_application(self):
        """A token that passes every check calls on_step_up_verified."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(), self._fresh(acr="gold", email="ana@example.org"), state
        )

        self.assertIsNone(reason)
        self.assertEqual(result, "granted:reveal")

    def test_an_unbound_state_is_refused_by_default(self):
        """An application that never binds the state to its caller would let
        one user complete a flow, and the action its context carries, that
        another user started."""
        from oidc.stepup_viewsets import StepUpCallbackMixin

        class View(StepUpCallbackMixin):
            def on_step_up_verified(self, request, claims, context):
                return "granted"

        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            View(), self._fresh(acr="gold", email="ana@example.org"), state
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "state_unbound")

    def test_a_callback_from_another_session_leaves_the_flow_open(self):
        """Otherwise any session that gets the state can cancel the flow of
        the user who started it."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        claims = self._fresh(acr="gold", email="ana@example.org")

        with patch(
            "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
        ) as exchange:
            refused = self._view(context_reason="state_user_mismatch")
            result, reason = refused.complete_step_up(
                SimpleNamespace(user=None), "code", state, "kc"
            )

        self.assertEqual((result, reason), (None, "state_user_mismatch"))
        exchange.assert_not_called()
        self.assertEqual(
            self._complete(self._view(), claims, state), ("granted:reveal", None)
        )

    def test_the_application_checks_its_own_state_first(self):
        """Before the token is examined, so a state belonging to someone else
        is reported as that rather than as a subject mismatch."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(context_reason="state_user_mismatch"),
            self._fresh(acr="gold", email="somebody@else.org"),
            state,
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "state_user_mismatch")

    def test_a_token_for_somebody_else_never_reaches_the_application(self):
        """The subject check refuses another user's token."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(), self._fresh(acr="gold", email="bo@example.org"), state
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "subject_mismatch")

    def test_a_weak_token_never_reaches_the_application(self):
        """The assurance check refuses a lower level."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(), self._fresh(acr="silver", email="ana@example.org"), state
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "claim_unmatched")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"kc": {**KEYCLOAK, "CHECK_EMAIL_VERIFIED": True}}
    )
    def test_an_unverified_email_is_refused_where_login_checks_it(self):
        """Otherwise an identity holding the user's address unverified, with
        its own factor, earns the user's grant."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", email="ana@example.org", email_verified=False),
            state,
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "email_unverified")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={"kc": {**KEYCLOAK, "CHECK_EMAIL_VERIFIED": True}}
    )
    def test_a_verified_email_passes_where_login_checks_it(self):
        """email_verified as padded text in any case counts as true."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", email="ana@example.org", email_verified=" True "),
            state,
        )

        self.assertIsNone(reason)
        self.assertEqual(result, "granted:reveal")

    def test_an_unverified_email_is_refused_where_login_does_not_check_it(self):
        """Step-up requires a verified address by default, whatever the login
        settings are."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", email="ana@example.org", email_verified=False),
            state,
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "email_unverified")

    def test_a_missing_email_verified_claim_is_refused_by_default(self):
        """The token does not show that the user holds the address."""
        claims = self._fresh(acr="gold", email="ana@example.org")
        del claims["email_verified"]
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(self._view(), claims, state)

        self.assertIsNone(result)
        self.assertEqual(reason, "email_unverified")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "STEP_UP": {**KEYCLOAK["STEP_UP"], "REQUIRE_VERIFIED_EMAIL": False},
            }
        }
    )
    def test_the_opt_out_falls_back_to_the_login_settings(self):
        """For a provider that proves address ownership in a different way.
        Login does not check the address here, so step-up does not either."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", email="ana@example.org", email_verified=False),
            state,
        )

        self.assertIsNone(reason)
        self.assertEqual(result, "granted:reveal")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "CHECK_EMAIL_VERIFIED": True,
                "STEP_UP": {**KEYCLOAK["STEP_UP"], "REQUIRE_VERIFIED_EMAIL": False},
            }
        }
    )
    def test_the_opt_out_keeps_the_login_check(self):
        """With the step-up check off, the login settings still apply."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", email="ana@example.org", email_verified=False),
            state,
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "email_unverified")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": BY_EMAILS})
    def test_a_match_in_the_emails_list_is_not_covered_by_email_verified(self):
        """``email_verified`` describes the ``email`` claim only. An alias in
        ``emails`` can be unverified at the provider."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(
                acr="gold",
                email="other@example.org",
                emails=["other@example.org", "ana@example.org"],
            ),
            state,
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "email_unverified")

    def test_a_fallback_to_the_emails_list_is_not_covered_by_email_verified(self):
        """email_verified covers only the email claim."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", email=" ", emails=["ana@example.org"]),
            state,
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "email_unverified")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": BY_EMAILS})
    def test_a_verified_email_claim_that_matched_passes_an_emails_binding(self):
        """The email claim matched, so email_verified covers it."""
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(
                acr="gold",
                email="Ana@Example.org",
                emails=["old@example.org", "ana@example.org"],
            ),
            state,
        )

        self.assertIsNone(reason)
        self.assertEqual(result, "granted:reveal")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **BY_EMAILS,
                "STEP_UP": {**BY_EMAILS["STEP_UP"], "REQUIRE_VERIFIED_EMAIL": False},
            }
        }
    )
    def test_a_provider_that_sends_only_emails_needs_the_opt_out(self):
        """Azure AD B2C sends only ``emails``, with no ``email_verified``."""
        claims = self._fresh(acr="gold", emails=["ana@example.org"])
        del claims["email_verified"]
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        result, reason = self._complete(self._view(), claims, state)

        self.assertIsNone(reason)
        self.assertEqual(result, "granted:reveal")

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={
            "kc": {
                **KEYCLOAK,
                "REQUIRE_VERIFIED_EMAIL": True,
                "STEP_UP": {
                    **KEYCLOAK["STEP_UP"],
                    "SUBJECT_CLAIM": "upn",
                    "SUBJECT_FIELD": "email",
                },
            }
        }
    )
    def test_a_claim_mapped_onto_the_email_field_follows_the_login_settings(self):
        """Login refuses this token, so step-up refuses it too. A verified
        flag passes, as it does for login."""
        for verified, expected in (
            (False, (None, "email_unverified")),
            (True, ("granted:reveal", None)),
        ):
            _, state = build_step_up_url("kc", context={"audience": "reveal"})
            claims = self._fresh(
                acr="gold", upn="ana@example.org", email_verified=verified
            )
            with self.subTest(verified=verified):
                self.assertEqual(self._complete(self._view(), claims, state), expected)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS={**SERVERS, "by-username": BY_USERNAME}
    )
    def test_the_subject_is_read_with_the_completing_servers_binding(self):
        """Not the first step-up server's: "kc" binds by email, so reading
        its binding here would compare the user's email to a username."""
        _, state = build_step_up_url("by-username", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", preferred_username="ana"),
            state,
            auth_server="by-username",
        )

        self.assertIsNone(reason)
        self.assertEqual(result, "granted:reveal")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"by-username": BY_USERNAME})
    def test_a_binding_on_another_claim_ignores_the_email_flag(self):
        """email_verified says nothing about a username."""
        _, state = build_step_up_url("by-username", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", preferred_username="ana", email_verified=False),
            state,
            auth_server="by-username",
        )

        self.assertIsNone(reason)
        self.assertEqual(result, "granted:reveal")

    @override_settings(STEP_UP_POPUP_ORIGIN="https://app.example")
    def test_the_popup_keeps_its_opener_and_is_not_stored(self):
        """Django's default Cross-Origin-Opener-Policy, same-origin, would
        null ``window.opener`` and the result would never reach the caller."""
        view = self._view()
        view.request = SimpleNamespace(csp_nonce="n-2")
        response = view.step_up_popup_response("g-1")

        self.assertEqual(response.status_code, 200)
        self.assertIn('nonce="n-2"', response.content.decode())
        self.assertEqual(response["Cross-Origin-Opener-Policy"], "unsafe-none")
        self.assertLessEqual(NEVER_CACHE, cache_directives(response))

    @override_settings(STEP_UP_POPUP_ORIGIN="https://app.example")
    def test_a_cache_middleware_does_not_store_the_popup(self):
        """A stored page would hand the grant to a replay of the callback URL,
        and no state check would run."""
        view = self._view()
        served = []

        def popup(request):
            served.append(request)
            return view.step_up_popup_response("g-1", request=request)

        middleware = CacheMiddleware(popup)
        for _ in range(2):
            request = RequestFactory().get(
                "/stepup/callback", {"code": "code", "state": "state"}
            )
            response = middleware(request)

            self.assertIn('"grant": "g-1"', response.content.decode())
        self.assertEqual(len(served), 2)

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": KEYCLOAK, "kc2": KEYCLOAK})
    def test_an_unnamed_server_is_read_from_the_state(self):
        """With two step-up servers, defaulting to the first would refuse
        every flow started against the second after the user proved a
        factor."""
        _, state = build_step_up_url("kc2", context={"audience": "reveal"})
        result, reason = self._complete(
            self._view(),
            self._fresh(acr="gold", email="ana@example.org"),
            state,
            auth_server=None,
        )

        self.assertIsNone(reason)
        self.assertEqual(result, "granted:reveal")

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"kc": KEYCLOAK, "kc2": KEYCLOAK})
    def test_an_unreadable_state_server_is_a_storage_failure(self):
        """A fallback to the default server would refuse a flow started
        against the second one as ``state_unknown`` once the cache answers.
        The flow stays open, so it completes after the outage."""
        self.assertEqual(stepup.find_step_up_auth_server(), "kc")
        view = self._view()
        _, state = build_step_up_url("kc2", context={"audience": "reveal"})
        real_get = cache.get
        reads = []

        def get_that_fails_first(key, *args, **kwargs):
            reads.append(key)
            if len(reads) == 1:
                raise ConnectionError
            return real_get(key, *args, **kwargs)

        with (
            patch.object(cache, "get", side_effect=get_that_fails_first),
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
            ) as exchange,
            patch.object(view, "verify_step_up_context") as context_check,
            self.assertLogs("oidc.stepup", "ERROR"),
        ):
            outcome = view.complete_step_up(SimpleNamespace(user=None), "code", state)

        self.assertEqual(outcome, (None, "storage_failed"))
        self.assertEqual(len(reads), 1)
        exchange.assert_not_called()
        context_check.assert_not_called()
        self.assertEqual(step_up_state_auth_server(state), "kc2")
        result, reason = self._complete(
            view,
            self._fresh(acr="gold", email="ana@example.org"),
            state,
            auth_server=None,
        )
        self.assertEqual((result, reason), ("granted:reveal", None))

    @override_settings(OPENID_CONNECT_AUTH_SERVERS={"login-only": {"STEP_UP": {}}})
    def test_no_step_up_server_is_reported_as_unavailable(self):
        """No server to redeem against is its own reason."""
        result, reason = self._complete(
            self._view(), self._fresh(), "unknown-state", auth_server=None
        )

        self.assertIsNone(result)
        self.assertEqual(reason, "step_up_unavailable")

    @override_settings(STEP_UP_POPUP_ORIGIN="https://app.example")
    def test_the_request_can_be_passed_in(self):
        """A view that is not class-based has no ``self.request``."""
        view = self._view()
        self.assertFalse(hasattr(view, "request"))

        response = view.step_up_popup_response(
            "g-1", request=SimpleNamespace(csp_nonce="n-3")
        )

        self.assertIn('nonce="n-3"', response.content.decode())

    @override_settings(STEP_UP_POPUP_ORIGIN="https://app.example")
    def test_a_flag_result_is_sent_as_verified_only(self):
        """An app that sets a session flag and returns True."""
        content = self._view().step_up_popup_response(True).content.decode()

        self.assertIn('"verified": true', content)
        self.assertNotIn('"grant"', content)

    @override_settings(STEP_UP_POPUP_ORIGIN="")
    def test_an_unset_popup_origin_is_a_server_error(self):
        """The page cannot post the result anywhere safe."""
        response = self._view().step_up_popup_response("g-1")

        self.assertEqual(response.status_code, 500)
        self.assertNotIn("g-1", response.content.decode())
        self.assertLessEqual(NEVER_CACHE, cache_directives(response))

    @override_settings(STEP_UP_POPUP_ORIGIN="https://app.example")
    def test_the_view_attribute_is_used_before_the_setting(self):
        """The log names the source that held the bad origin."""
        view = self._view()
        view.step_up_popup_origin = "*"

        with self.assertLogs("oidc.stepup_viewsets", "ERROR") as logs:
            response = view.step_up_popup_response("g-1")

        self.assertEqual(response.status_code, 500)
        self.assertIn("step_up_popup_origin is not", logs.output[0])

    @override_settings(STEP_UP_POPUP_ORIGIN="")
    def test_a_flow_without_the_popup_needs_no_popup_origin(self):
        """An application can act on the result in on_step_up_verified and
        redirect, so complete_step_up does not read the popup origin."""
        view = self._view()
        self.assertIsNone(view.step_up_popup_origin)
        _, state = build_step_up_url("kc", context={"audience": "reveal"})

        result = self._complete(
            view, self._fresh(acr="gold", email="ana@example.org"), state
        )

        self.assertEqual(result, ("granted:reveal", None))

    @override_settings(STEP_UP_POPUP_ORIGIN="")
    def test_the_popup_callback_posts_the_result(self):
        """The origin is found as the page finds it: the view attribute
        first."""
        view = self._view()
        view.step_up_popup_origin = "https://other.example"
        _, state = build_step_up_url("kc", context={"audience": "reveal"})

        with patch("oidc.stepup._read_state", wraps=stepup._read_state) as read:
            response = self._complete(
                view,
                self._fresh(acr="gold", email="ana@example.org"),
                state,
                auth_server=None,
                method="step_up_popup_callback",
            )

        read.assert_called()
        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertIn('"grant": "granted:reveal"', content)
        self.assertIn('"https://other.example"', content)
        self.assertEqual(response["Cross-Origin-Opener-Policy"], "unsafe-none")

    def test_the_popup_callback_with_no_usable_origin_touches_nothing(self):
        """The page could not post the result. So the callback does not read
        or spend the state, sends no token request and reaches no hook."""
        for origin in ("", None, "*"):
            view = self._view()
            _, state = build_step_up_url("kc", context={"audience": "reveal"})
            with (
                self.subTest(origin=origin),
                override_settings(STEP_UP_POPUP_ORIGIN=origin),
                patch("oidc.stepup._read_state", wraps=stepup._read_state) as read,
                patch(
                    "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
                ) as exchange,
                patch.object(view, "verify_step_up_context") as context_check,
                patch.object(view, "on_step_up_verified") as hook,
                self.assertLogs("oidc.stepup_viewsets", "ERROR") as logs,
            ):
                response = view.step_up_popup_callback(
                    SimpleNamespace(user=None), "code", state
                )

                self.assertEqual(response.status_code, 500)
                self.assertLessEqual(NEVER_CACHE, cache_directives(response))
                self.assertIn("STEP_UP_POPUP_ORIGIN is not", logs.output[0])
                read.assert_not_called()
                exchange.assert_not_called()
                context_check.assert_not_called()
                hook.assert_not_called()
            self.assertEqual(step_up_state_auth_server(state), "kc")

    @override_settings(STEP_UP_POPUP_ORIGIN="https://app.example")
    def test_the_view_attribute_sets_the_target_origin(self):
        """A view can post to an origin other than the setting's."""
        view = self._view()
        view.step_up_popup_origin = "https://other.example"

        response = view.step_up_popup_response("g-1")

        self.assertEqual(response.status_code, 200)
        self.assertIn('"https://other.example"', response.content.decode())
        self.assertNotIn("https://app.example", response.content.decode())

    @override_settings(STEP_UP_POPUP_ORIGIN="*")
    def test_the_setting_is_named_when_it_holds_the_bad_origin(self):
        """The log names the setting when no view attribute is set."""
        with self.assertLogs("oidc.stepup_viewsets", "ERROR") as logs:
            self._view().step_up_popup_response("g-1")

        self.assertIn("STEP_UP_POPUP_ORIGIN is not", logs.output[0])

    def test_a_grant_the_cache_did_not_store_is_a_refusal(self):
        """The popup must report a failure, not hand over a grant that fails
        on its first use. A refused write and a lost connection both count,
        because the state and the code are already used."""
        from oidc.stepup_grants import issue_grant, spend_grant
        from oidc.stepup_viewsets import StepUpCallbackMixin

        class View(StepUpCallbackMixin):
            def verify_step_up_context(self, request, context):
                return None

            def on_step_up_verified(self, request, claims, context):
                return issue_grant("ana", context["audience"])

        claims = self._fresh(acr="gold", email="ana@example.org")
        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        grant, reason = self._complete(View(), claims, state)
        self.assertIsNone(reason)
        self.assertTrue(spend_grant("ana", "reveal", grant))

        for failure in ({"return_value": False}, {"side_effect": ConnectionError}):
            _, state = build_step_up_url("kc", context={"audience": "reveal"})
            with (
                self.subTest(failure=failure),
                patch("oidc.utils.cache.add", **failure),
            ):
                result, reason = self._complete(View(), claims, state)

                self.assertIsNone(result)
                self.assertEqual(reason, "storage_failed")

    def test_an_error_report_leaves_out_the_code_state_and_claims(self):
        """An application error after verification would otherwise put the
        authorization code, the state and the token's claims in the report."""
        from oidc.stepup_viewsets import StepUpCallbackMixin

        class View(StepUpCallbackMixin):
            def verify_step_up_context(self, request, context):
                return None

            def on_step_up_verified(self, request, claims, context):
                raise RuntimeError("application failure")

        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        frames = escaped_frames(
            lambda: self._complete(
                View(), self._fresh(acr="gold", email="ana@example.org"), state
            ),
            RuntimeError,
            "complete_step_up",
        )

        self.assertEqual(frames[0].f_locals.get("state"), state)
        reported = str(reported_locals(frames[0]))
        for value in (state, "ana@example.org"):
            self.assertNotIn(value, reported)

    def test_an_error_report_leaves_out_the_popup_callback_code_and_state(self):
        """Django reads the nearest decorated caller frame. No caller here
        is decorated, so only the method's own decorator hides its locals."""
        from oidc.stepup_viewsets import StepUpCallbackMixin

        class View(StepUpCallbackMixin):
            step_up_popup_origin = "https://app.example"

            def verify_step_up_context(self, request, context):
                return None

            def on_step_up_verified(self, request, claims, context):
                raise RuntimeError("application failure")

        _, state = build_step_up_url("kc", context={"audience": "reveal"})
        frames = escaped_frames(
            lambda: self._complete(
                View(),
                self._fresh(acr="gold", email="ana@example.org"),
                state,
                method="step_up_popup_callback",
            ),
            RuntimeError,
            "step_up_popup_callback",
        )

        self.assertEqual(frames[0].f_locals.get("code"), "code")
        self.assertEqual(frames[0].f_locals.get("state"), state)
        reported = reported_locals(frames[0])
        hidden = SafeExceptionReporterFilter.cleansed_substitute
        self.assertEqual(reported["code"], hidden)
        self.assertEqual(reported["state"], hidden)

    def test_an_error_report_leaves_out_the_popup_response_grant(self):
        """An application can call the method from its own view. A caller
        decorated with a list of names would give the method only that
        list, and the report would show the grant and the page."""
        view = self._view()
        view.step_up_popup_origin = "https://app.example"
        grant = new_token()

        @sensitive_variables("code", "state")
        def view_with_named_variables():
            return view.step_up_popup_response(grant)

        for caller in (
            view_with_named_variables,
            lambda: view.step_up_popup_response(grant),
        ):
            with self.subTest(caller=caller.__name__):
                with patch(
                    "oidc.stepup_viewsets.add_never_cache_headers",
                    side_effect=RuntimeError("application failure"),
                ):
                    frames = escaped_frames(
                        caller, RuntimeError, "step_up_popup_response"
                    )

                self.assertEqual(frames[0].f_locals.get("result"), grant)
                self.assertIn(grant, frames[0].f_locals.get("html"))
                for frame in frames:
                    self.assertNotIn(grant, str(reported_locals(frame)))


# README.md starts the flow against "keycloak".
README_SERVERS = {**SERVERS, "keycloak": KEYCLOAK}


@override_settings(
    OPENID_CONNECT_AUTH_SERVERS=README_SERVERS,
    STEP_UP_POPUP_ORIGIN="https://app.example",
)
class TestReadmeCallback(TestCase):
    """The start and the callback that README.md shows, copied in
    tests/readme_views.py"""

    def setUp(self):
        cache.clear()

    @staticmethod
    def _start(session, pk=1, action="reveal-key"):
        request = SimpleNamespace(user=SimpleNamespace(pk=pk), session=session)
        _url, state = start_step_up(request, action)
        return state

    @staticmethod
    def _callback(state, session, pk=1):
        """The callback response, and the mock of the token request."""
        request = RequestFactory().get(
            "/stepup/callback", {"code": "code", "state": state}
        )
        request.user = SimpleNamespace(pk=pk, email="ana@example.org")
        request.session = session
        claims = {
            "acr": "gold",
            "auth_time": time.time(),
            "email": "ana@example.org",
            "email_verified": True,
            "nonce": flow_nonce(state),
        }
        with (
            patch(
                "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code",
                return_value={"id_token": "t"},
            ) as exchange,
            patch(
                "oidc.stepup.OpenIDClient.verify_and_decode_id_token",
                return_value=claims,
            ),
        ):
            return StepUpCallback.as_view()(request), exchange

    @staticmethod
    def _grant(response):
        sent = re.search(r'"grant": "([^"]+)"', response.content.decode())
        return sent.group(1) if sent else None

    def test_the_readme_shows_this_code(self):
        """The README block is the module without its docstring. A change
        to one only would test code that the README does not show."""
        readme = README_PATH.read_text(encoding="utf-8")
        opening = "```python\nimport secrets\n"
        self.assertEqual(readme.count(opening), 1)
        start = readme.index(opening) + len("```python\n")
        shown = readme[start : readme.index("\n```", start) + 1]
        module = Path(readme_views.__file__).read_text(encoding="utf-8")
        docstring = f'"""{readme_views.__doc__}"""\n\n'
        self.assertTrue(module.startswith(docstring))

        self.assertEqual(shown, module[len(docstring) :])

    def test_it_issues_a_grant_for_the_user_and_the_action(self):
        """A copy of the example must complete. The inherited success hook
        raises NotImplementedError after the code exchange."""
        session = {}
        state = self._start(session)
        self.assertIsInstance(session.get("step_up_binding"), str)

        response, _exchange = self._callback(state, session)

        self.assertEqual(response.status_code, 200)
        grant = self._grant(response)
        self.assertIsNotNone(grant, response.content)
        self.assertFalse(spend_grant(1, "disable-2fa", grant))
        self.assertFalse(spend_grant(2, "reveal-key", grant))
        self.assertTrue(spend_grant(1, "reveal-key", grant))

    def test_a_callback_from_another_session_or_user_is_refused(self):
        """The binding ties the flow to the session that started it. A
        refused callback sends no token request and leaves the state for
        that session."""
        cases = {
            "no binding in the session": ({}, 1),
            "a different binding": ({"step_up_binding": new_token()}, 1),
            "a different user": (None, 2),
        }
        for case, (other_session, pk) in cases.items():
            session = {}
            state = self._start(session)
            with self.subTest(case):
                callback_session = session if other_session is None else other_session
                response, exchange = self._callback(state, callback_session, pk)

                self.assertIn('"error": "state_unbound"', response.content.decode())
                exchange.assert_not_called()
                self.assertEqual(step_up_state_auth_server(state), "keycloak")

    def test_a_binding_that_is_not_text_is_refused(self):
        """constant_time_compare encodes both sides, so the binding as bytes
        would compare equal to the stored text."""
        session = {}
        state = self._start(session)
        binding = session["step_up_binding"]
        for stored in (binding.encode(), None, 1):
            with self.subTest(stored=stored):
                response, exchange = self._callback(state, {"step_up_binding": stored})

                self.assertIn('"error": "state_unbound"', response.content.decode())
                exchange.assert_not_called()
                self.assertEqual(step_up_state_auth_server(state), "keycloak")

    def test_a_failed_start_leaves_the_open_flow_able_to_complete(self):
        """A second start that cannot store its state must not replace the
        binding of the flow that is open."""
        session = {}
        state = self._start(session)
        with (
            patch("oidc.stepup.add_to_cache", side_effect=CacheWriteFailed("down")),
            self.assertRaises(CacheWriteFailed),
        ):
            self._start(session)

        response, _exchange = self._callback(state, session)

        self.assertIsNotNone(self._grant(response), response.content)

    def test_an_unusable_popup_origin_leaves_the_flow_untouched(self):
        """The page could not post the result. So the callback keeps the
        state, sends no token request and reaches no hook."""
        for origin in ("", None, "*"):
            session = {}
            state = self._start(session)
            request = RequestFactory().get(
                "/stepup/callback", {"code": "code", "state": state}
            )
            request.user = SimpleNamespace(pk=1, email="ana@example.org")
            request.session = session
            with (
                self.subTest(origin=origin),
                override_settings(STEP_UP_POPUP_ORIGIN=origin),
                patch(
                    "oidc.stepup.OpenIDClient.retrieve_tokens_using_auth_code"
                ) as exchange,
                patch.object(StepUpCallback, "verify_step_up_context") as check,
                patch.object(StepUpCallback, "on_step_up_verified") as hook,
            ):
                response = StepUpCallback.as_view()(request)

                self.assertEqual(response.status_code, 500)
                exchange.assert_not_called()
                check.assert_not_called()
                hook.assert_not_called()
                self.assertEqual(step_up_state_auth_server(state), "keycloak")
