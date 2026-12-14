from django.urls import path

from . import api_views

urlpatterns = [
    path("", api_views.RequestView.as_view(), name="api-email-login"),
    path("verify/", api_views.VerifyView.as_view(), name="api-email-login-verify"),
]
