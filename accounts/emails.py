"""Email verification and password-reset helpers shared by the web views and the API."""

from django.contrib.auth import get_user_model
from django.contrib.auth.forms import PasswordResetForm
from django.contrib.auth.tokens import default_token_generator
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

from connected_apps.services import revoke_user_tokens
from tenants.links import absolute_link, entry_prefix

from .tokens import email_verification_token

User = get_user_model()

PASSWORD_RESET_SUBJECT_TEMPLATE = "emails/password_reset_subject.txt"
PASSWORD_RESET_EMAIL_TEMPLATE = "emails/password_reset.txt"


def encode_uid(user):
    return urlsafe_base64_encode(force_bytes(user.pk))


def user_from_uid(uidb64):
    try:
        return User.objects.get(pk=force_str(urlsafe_base64_decode(uidb64)))
    except (TypeError, ValueError, OverflowError, ValidationError, User.DoesNotExist):
        return None


# ---------------------------------------------------------------------------
# Email verification
# ---------------------------------------------------------------------------

def send_verification_email(request, user):
    token = email_verification_token.make_token(user)
    verify_url = absolute_link(request, reverse("verify_email", args=[encode_uid(user), token]))
    context = {"user": user, "verify_url": verify_url}
    subject = render_to_string("emails/verify_email_subject.txt", context).strip()
    body = render_to_string("emails/verify_email.txt", context)
    send_mail(subject, body, None, [user.email])


def resend_verification_email(request, email):
    """Silently does nothing for unknown / already-verified emails (no account enumeration)."""
    user = User.objects.filter(email__iexact=email, email_verified=False).first()
    if user is not None:
        send_verification_email(request, user)


def verify_email(uidb64, token):
    """Mark the user verified + active. Returns the user, or None if the link is invalid/used/expired."""
    user = user_from_uid(uidb64)
    if user is None or user.email_verified or not email_verification_token.check_token(user, token):
        return None
    user.email_verified = True
    user.is_active = True
    user.save(update_fields=["email_verified", "is_active", "last_updated"])
    return user


def is_unverified_with_valid_password(username, password):
    """Lets login explain *why* it failed, but only to someone who knows the password."""
    user = User.objects.filter(username=username, email_verified=False, is_active=False).first()
    return user is not None and user.check_password(password)


# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------

def send_password_reset_email(request, email):
    """Uses Django's PasswordResetForm, so the API and web flows send the same email.

    Silently does nothing for unknown emails, inactive users and users without a usable password.
    """
    form = PasswordResetForm({"email": email})
    if form.is_valid():
        form.save(
            request=request,
            use_https=request.is_secure(),
            subject_template_name=PASSWORD_RESET_SUBJECT_TEMPLATE,
            email_template_name=PASSWORD_RESET_EMAIL_TEMPLATE,
            extra_email_context={"tenant_entry": entry_prefix(request)},
        )


def check_password_reset_token(uidb64, token):
    user = user_from_uid(uidb64)
    if user is None or not default_token_generator.check_token(user, token):
        return None
    return user


def revoke_refresh_tokens(user):
    """Log the user out everywhere: every API session and every connected app."""
    revoke_user_tokens(user)
    for token in OutstandingToken.objects.filter(user=user):
        BlacklistedToken.objects.get_or_create(token=token)
