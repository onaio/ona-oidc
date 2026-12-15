"""A step-up callback route below the login callback, registered first"""

from django.http import HttpResponse
from django.urls import include, path


def step_up_callback(request):
    return HttpResponse()


urlpatterns = [
    path("oidc/kc/callback/step-up/", step_up_callback, name="step_up_callback"),
    path("", include("oidc.urls", namespace="oidc")),
]
