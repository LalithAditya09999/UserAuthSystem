from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from . import emails
from .forms import EmailForm, ProfileForm, RegisterForm


@login_required
def home(request):
    if request.user.is_staff:
        return redirect("users:manage")
    return redirect("profile")


def register(request):
    if request.user.is_authenticated:
        return redirect("home")
    form = RegisterForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save(commit=False)
        user.is_active = False  # activated by the emailed verification link
        user.save()
        emails.send_verification_email(request, user)
        return render(request, "accounts/check_email.html", {"email": user.email, "purpose": "verify"})
    return render(request, "accounts/register.html", {"form": form})


def verify_email(request, uidb64, token):
    user = emails.verify_email(uidb64, token)
    if user is None:
        messages.error(request, "That verification link is invalid, expired or has already been used.")
        return redirect("resend_verification")
    messages.success(request, "Email verified! You can now log in.")
    return redirect("login")


def resend_verification(request):
    form = EmailForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        emails.resend_verification_email(request, form.cleaned_data["email"])
        return render(request, "accounts/check_email.html", {"email": form.cleaned_data["email"], "purpose": "verify"})
    return render(request, "accounts/resend_verification.html", {"form": form})


@login_required
def profile(request):
    old_email = request.user.email
    form = ProfileForm(request.POST or None, instance=request.user)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        if user.email.lower() != old_email.lower():
            user.email_verified = False
            user.save(update_fields=["email_verified", "last_updated"])
            emails.send_verification_email(request, user)
            messages.info(request, f"We sent a verification link to {user.email}.")
        messages.success(request, "Profile updated.")
        return redirect("profile")
    return render(request, "accounts/profile.html", {"form": form})


@login_required
@require_POST
def delete_account(request):
    request.user.delete()  # soft delete
    logout(request)
    messages.info(request, "Your account has been deleted.")
    return redirect("login")


class PasswordResetConfirmView(auth_views.PasswordResetConfirmView):
    """Django's reset-confirm page, which also logs the user out of every API session."""

    def form_valid(self, form):
        response = super().form_valid(form)
        emails.revoke_refresh_tokens(form.user)
        return response
