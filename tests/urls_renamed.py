"""The login viewset on routes that a project names itself."""

from django.urls import path

from oidc.viewsets import UserModelOpenIDConnectViewset

urlpatterns = [
    path(
        "sso/<str:auth_server>/done",
        UserModelOpenIDConnectViewset.as_view({"get": "callback", "post": "callback"}),
        name="sso_done",
    ),
    path(
        "sso/<str:auth_server>/start",
        UserModelOpenIDConnectViewset.as_view({"get": "login"}),
        name="sso_start",
    ),
]
