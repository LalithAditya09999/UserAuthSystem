from django.urls import path

from . import api_views

urlpatterns = [
    path("register/", api_views.RegisterView.as_view(), name="api-register"),
    path("login/", api_views.LoginView.as_view(), name="api-login"),
    path("refresh/", api_views.RefreshView.as_view(), name="api-refresh"),
    path("logout/", api_views.LogoutView.as_view(), name="api-logout"),
    path("me/", api_views.MeView.as_view(), name="api-me"),
    path("change-password/", api_views.ChangePasswordView.as_view(), name="api-change-password"),
    path("verify-email/", api_views.VerifyEmailView.as_view(), name="api-verify-email"),
    path("verify-email/resend/", api_views.ResendVerificationView.as_view(), name="api-resend-verification"),
    path("password-reset/", api_views.PasswordResetView.as_view(), name="api-password-reset"),
    path("password-reset/confirm/", api_views.PasswordResetConfirmView.as_view(), name="api-password-reset-confirm"),
]
