from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.utils.decorators import method_decorator
from django.views.decorators.http import require_POST

from . import services
from .audit import Action
from .forms import EmailForm, ProfileForm, RegisterForm
from .security import ratelimit_view

HOUR = 60 * 60


@login_required
def home(request):
    if request.user.is_staff:
        return redirect("users:manage")
    return redirect("profile")


@ratelimit_view("web-register", limit=10, period_seconds=HOUR)
def register(request):
    if request.user.is_authenticated:
        return redirect("home")
    form = RegisterForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = services.register_user(request, form.save(commit=False))
        return render(request, "accounts/check_email.html", {"email": user.email, "purpose": "verify"})
    return render(request, "accounts/register.html", {"form": form})


def verify_email(request, uidb64, token):
    user = services.verify_email(request, uidb64, token)
    if user is None:
        messages.error(request, "That verification link is invalid, expired or has already been used.")
        return redirect("resend_verification")
    messages.success(request, "Email verified! You can now log in.")
    return redirect("login")


@ratelimit_view("web-resend-verification", limit=10, period_seconds=HOUR)
def resend_verification(request):
    form = EmailForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        services.resend_verification(request, form.cleaned_data["email"])
        return render(request, "accounts/check_email.html", {"email": form.cleaned_data["email"], "purpose": "verify"})
    return render(request, "accounts/resend_verification.html", {"form": form})


@login_required
def profile(request):
    user = request.user
    old_email = user.email
    form = ProfileForm(request.POST or None, instance=user)
    if request.method == "POST" and form.is_valid():
        changed = set(form.changed_data)
        form.save()
        services.profile_updated(request, user, old_email=old_email, changed_fields=changed)
        if user.email.lower() != old_email.lower():
            messages.info(request, f"We sent a verification link to {user.email}.")
        messages.success(request, "Profile updated.")
        return redirect("profile")
    return render(request, "accounts/profile.html", {"form": form})


@login_required
@require_POST
def delete_account(request):
    services.delete_own_account(request, request.user)
    logout(request)
    messages.info(request, "Your account has been deleted.")
    return redirect("login")


class PasswordChangeView(auth_views.PasswordChangeView):
    """Django's change-password page, which also logs the user out of every API session."""

    template_name = "accounts/password_change.html"
    success_url = reverse_lazy("profile")

    def form_valid(self, form):
        response = super().form_valid(form)
        services.password_changed(self.request, form.user, action=Action.PASSWORD_CHANGED)
        messages.success(self.request, "Password updated. Other sessions have been logged out.")
        return response


@method_decorator(ratelimit_view("web-password-reset", limit=10, period_seconds=HOUR), name="dispatch")
class PasswordResetView(auth_views.PasswordResetView):
    """Django's reset page, sending through the shared service (per-address limit + audit)."""

    def form_valid(self, form):
        services.request_password_reset(self.request, form.cleaned_data["email"])
        return redirect(self.get_success_url())


class PasswordResetConfirmView(auth_views.PasswordResetConfirmView):
    """Django's reset-confirm page, which also logs the user out of every API session."""

    def form_valid(self, form):
        response = super().form_valid(form)
        services.password_changed(self.request, form.user, action=Action.PASSWORD_RESET)
        return response
