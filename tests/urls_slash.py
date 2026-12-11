"""A login callback route that ends with a slash, as a project can set it."""

from django.http import HttpResponse
from django.urls import path


def _callback(request):
    return HttpResponse()


urlpatterns = [path("sso/callback/", _callback, name="openid_connect_callback")]
