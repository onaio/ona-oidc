"""The step-up start and callback as README.md shows them. Keep the two the
same."""

import secrets

from django.views.decorators.debug import sensitive_variables

from oidc.stepup import build_step_up_url


@sensitive_variables("binding", "context", "url", "state")
def start_step_up(request, action):
    binding = secrets.token_urlsafe(32)
    context = {"user": request.user.pk, "action": action, "binding": binding}
    url, state = build_step_up_url("keycloak", context)
    request.session["step_up_binding"] = binding
    return url, state
