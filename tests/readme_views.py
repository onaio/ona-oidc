"""The step-up start and callback as README.md shows them. Keep the two the
same."""

import secrets

from django.utils.crypto import constant_time_compare
from django.views import View
from django.views.decorators.debug import sensitive_variables

from oidc.stepup import build_step_up_url
from oidc.stepup_grants import issue_grant
from oidc.stepup_viewsets import StepUpCallbackMixin


@sensitive_variables("binding", "context", "url", "state")
def start_step_up(request, action):
    binding = secrets.token_urlsafe(32)
    context = {"user": request.user.pk, "action": action, "binding": binding}
    url, state = build_step_up_url("keycloak", context)
    request.session["step_up_binding"] = binding
    return url, state


class StepUpCallback(StepUpCallbackMixin, View):
    http_method_names = ["get"]

    @sensitive_variables()
    def get(self, request):
        code = request.GET.get("code", "")
        state = request.GET.get("state", "")
        return self.step_up_popup_callback(request, code, state)

    def verify_step_up_context(self, request, context):
        expected = request.session.get("step_up_binding")
        presented = context.get("binding")
        if not isinstance(expected, str) or not isinstance(presented, str):
            return "state_unbound"
        if not constant_time_compare(expected, presented):
            return "state_unbound"
        if context.get("user") != request.user.pk:
            return "state_unbound"
        return None

    def on_step_up_verified(self, request, claims, context):
        return issue_grant(request.user.pk, context["action"])
