from django.contrib.auth import views as auth_views
from django.urls import path

from connected_apps.views import disconnect, my_apps

from . import views
from .security import ratelimit_view

# Per-IP cap on login POSTs (password spraying across many usernames). Per-account
# brute force is handled by django-axes lockouts.
login_view = ratelimit_view("web-login", limit=30, period_seconds=10 * 60)(views.LoginView.as_view())

urlpatterns = [
    path("", views.home, name="home"),
    path("login/", login_view, name="login"),
    path("logout/", views.log_out, name="logout"),
    path("register/", views.register, name="register"),
    path("profile/", views.profile, name="profile"),
    path("profile/delete/", views.delete_account, name="delete_account"),
    path("account/security/", views.security, name="security"),
    path("account/apps/", my_apps, name="my_apps"),
    path("account/apps/<int:pk>/disconnect/", disconnect, name="disconnect_app"),
    path("password/change/", views.PasswordChangeView.as_view(), name="password_change"),
    # Email verification
    path("verify-email/resend/", views.resend_verification, name="resend_verification"),
    path("verify-email/<uidb64>/<token>/", views.verify_email, name="verify_email"),
    # Password reset (same email templates as the API)
    path("password/reset/", views.PasswordResetView.as_view(), name="password_reset"),
    path("password/reset/sent/", auth_views.PasswordResetDoneView.as_view(), name="password_reset_done"),
    path("reset/<uidb64>/<token>/", views.PasswordResetConfirmView.as_view(), name="password_reset_confirm"),
    path("reset/done/", auth_views.PasswordResetCompleteView.as_view(), name="password_reset_complete"),
]
