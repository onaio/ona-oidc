"""The step-up callback view as README.md shows it. Keep the two the same."""

from django.utils.crypto import constant_time_compare
from django.views import View
from django.views.decorators.debug import sensitive_variables

from oidc.stepup_grants import issue_grant
from oidc.stepup_viewsets import StepUpCallbackMixin


class StepUpCallback(StepUpCallbackMixin, View):
    @sensitive_variables("code", "state")
    def get(self, request):
        code = request.GET.get("code", "")
        state = request.GET.get("state", "")
        result, reason = self.complete_step_up(request, code, state)
        return self.step_up_popup_response(result, reason)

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
