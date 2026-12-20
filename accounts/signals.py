"""Audit hooks for Django's own auth signals (web logins, failed logins from web *and* API) and axes lockouts."""

from axes.signals import user_locked_out
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from .audit import Action, record

User = get_user_model()


def _user_by_username(username):
    if not username:
        return None
    return User.all_objects.filter(username__iexact=username).first()


def _channel(request):
    return "api" if request is not None and request.path.startswith("/api/") else "web"


@receiver(user_logged_in)
def on_logged_in(sender, request, user, **kwargs):
    # accounts.login_flow sets login_method ("password", "email_code", "google", "passkey", ...).
    method = getattr(request, "login_method", "password")
    mfa = getattr(request, "login_mfa", False)
    record(
        Action.LOGIN_SUCCEEDED, request=request, actor=user, target=user,
        channel=_channel(request), method=method, mfa=mfa,
    )


@receiver(user_logged_out)
def on_logged_out(sender, request, user, **kwargs):
    if user is not None:
        record(Action.LOGGED_OUT, request=request, actor=user, target=user, channel="web")


@receiver(user_login_failed)
def on_login_failed(sender, credentials, request=None, **kwargs):
    # Django has already masked the password in `credentials`; only the username is kept.
    username = str(credentials.get("username", ""))[:150]
    record(Action.LOGIN_FAILED, request=request, target=_user_by_username(username), username=username)


@receiver(user_locked_out)
def on_locked_out(sender, request, username=None, ip_address=None, **kwargs):
    username = (username or "").split(":", 1)[-1]  # drop the tenant prefix from axes_username
    record(Action.LOCKED_OUT, request=request, target=_user_by_username(username), username=username)
