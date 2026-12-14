from django.contrib import messages
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from accounts import login_flow
from accounts.security import ratelimit_view
from features.registry import feature_required

from . import services
from .forms import CodeForm, RequestForm

HOUR = 60 * 60


@feature_required("magic_login")
@ratelimit_view("web-email-login", limit=10, period_seconds=HOUR)
def request_link(request):
    form = RequestForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"]
        services.request_sign_in(request, email)
        return render(request, "magic_login/enter_code.html", {"form": CodeForm(initial={"email": email})})
    return render(request, "magic_login/request.html", {"form": form})


@feature_required("magic_login")
@ratelimit_view("web-email-code", limit=20, period_seconds=HOUR)
@require_http_methods(["POST"])
def verify_code(request):
    form = CodeForm(request.POST)
    if form.is_valid():
        user = services.redeem_code(form.cleaned_data["email"], form.cleaned_data["code"])
        if user is not None:
            return login_flow.web_login(request, user, login_flow.EMAIL_CODE)
        form.add_error("code", "That code is wrong or has expired.")
    return render(request, "magic_login/enter_code.html", {"form": form})


@feature_required("magic_login")
def confirm_link(request, token):
    """GET shows a button; POST signs in. Email scanners that pre-open links (GET) can't use up the link."""
    if request.method == "POST":
        user = services.redeem_link(token)
        if user is not None:
            return login_flow.web_login(request, user, login_flow.EMAIL_LINK)
        messages.error(request, "That sign-in link is invalid, expired or already used. Request a new one.")
        return redirect("magic_login:request")
    return render(request, "magic_login/confirm.html")
