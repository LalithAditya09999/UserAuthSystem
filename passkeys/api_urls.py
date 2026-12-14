from django.urls import path

from . import api_views

urlpatterns = [
    path("", api_views.PasskeyListView.as_view(), name="api-passkeys"),
    path("<uuid:pk>/", api_views.PasskeyDeleteView.as_view(), name="api-passkey-delete"),
    path("register/options/", api_views.RegisterOptionsView.as_view(), name="api-passkey-register-options"),
    path("register/", api_views.RegisterView.as_view(), name="api-passkey-register"),
    path("login/options/", api_views.LoginOptionsView.as_view(), name="api-passkey-login-options"),
    path("login/", api_views.LoginView.as_view(), name="api-passkey-login"),
]
