from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from accounts import login_flow
from accounts.security import ratelimit_view
from features.registry import feature_required

from . import services
from .forms import CodeForm, DisableForm

SETUP_SESSION_KEY = "mfa_setup_secret"


@feature_required("totp")
@login_required
def manage(request):
    """Turn on 2FA (scan QR, confirm a code) or, if on, view status / regenerate codes / turn off."""
    user = request.user
    if services.has_totp(user):
        context = {
            "enabled": True,
            "remaining": services.remaining_backup_codes(user),
            "regenerate_form": CodeForm(prefix="regen"),
            "disable_form": DisableForm(prefix="disable", user=user),
        }
        return render(request, "mfa/manage.html", context)

    secret = request.session.get(SETUP_SESSION_KEY) or services.new_secret()
    request.session[SETUP_SESSION_KEY] = secret
    form = CodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        codes = services.confirm_setup(request, user, secret, form.cleaned_data["code"])
        if codes is not None:
            request.session.pop(SETUP_SESSION_KEY, None)
            return render(request, "mfa/backup_codes.html", {"codes": codes, "first_time": True})
        form.add_error("code", "That code didn't match. Check your phone's clock and try the newest code.")
    uri = services.provisioning_uri(user, secret)
    context = {"enabled": False, "form": form, "secret": secret, "qr": services.qr_data_uri(uri)}
    return render(request, "mfa/manage.html", context)


@feature_required("totp")
@login_required
@require_POST
def regenerate(request):
    form = CodeForm(request.POST, prefix="regen")
    if form.is_valid() and services.verify(request, request.user, form.cleaned_data["code"]):
        codes = services.regenerate_backup_codes(request, request.user)
        return render(request, "mfa/backup_codes.html", {"codes": codes, "first_time": False})
    messages.error(request, "That code didn't match.")
    return redirect("mfa:manage")


@feature_required("totp")
@login_required
@require_POST
def disable(request):
    form = DisableForm(request.POST, prefix="disable", user=request.user)
    if form.is_valid() and services.verify(request, request.user, form.cleaned_data["code"]):
        services.disable(request, request.user)
        messages.success(request, "Two-factor authentication is off.")
    else:
        messages.error(request, "Wrong password or code; 2FA is still on.")
    return redirect("mfa:manage")


@ratelimit_view("web-mfa", limit=30, period_seconds=10 * 60)
def challenge(request):
    """Second step of sign-in for accounts with 2FA."""
    if login_flow.pending_web_login(request) is None:
        messages.error(request, "Your sign-in expired. Please log in again.")
        return redirect("login")
    form = CodeForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            response = login_flow.complete_web_challenge(request, form.cleaned_data["code"])
        except login_flow.ChallengeFailed as exc:
            messages.error(request, str(exc))
            return redirect("login")
        if response is not None:
            return response
        form.add_error("code", "That code didn't match.")
    return render(request, "mfa/challenge.html", {"form": form})
