"""Account workflows shared by the HTML views and the REST API.

Validation stays in forms/serializers; these functions do the writes, the side effects
(emails, token revocation) and the audit trail in one place, so the web and API flows
can't drift apart.
"""

from django.contrib.auth import get_user_model
from django.db import transaction

from features.registry import is_enabled

from . import emails
from .audit import Action, record
from .security import is_rate_limited

User = get_user_model()

# Verification / reset emails per address per hour: stops someone flooding a victim's inbox
# from many IPs (the per-IP limits alone wouldn't).
EMAILS_PER_ADDRESS = 3
EMAIL_WINDOW_SECONDS = 60 * 60


# ---------------------------------------------------------------------------
# Self-service
# ---------------------------------------------------------------------------

def register_user(request, user):
    """Save a new self-registered user.

    With the email_verification feature on, the account stays inactive until the emailed link is used.
    """
    must_verify = is_enabled("email_verification")
    user.is_active = not must_verify
    user.email_verified = False
    user.save()
    record(Action.REGISTERED, request=request, actor=user, target=user)
    if must_verify:
        emails.send_verification_email(request, user)
    return user


def verify_email(request, uidb64, token):
    user = emails.verify_email(uidb64, token)
    if user is not None:
        record(Action.EMAIL_VERIFIED, request=request, actor=user, target=user)
    return user


def resend_verification(request, email):
    if is_rate_limited("verify-email", email, EMAILS_PER_ADDRESS, EMAIL_WINDOW_SECONDS):
        return
    emails.resend_verification_email(request, email)


def request_password_reset(request, email):
    """Silently does nothing for unknown emails or when the per-address limit is hit (no enumeration)."""
    if is_rate_limited("reset-email", email, EMAILS_PER_ADDRESS, EMAIL_WINDOW_SECONDS):
        return
    emails.send_password_reset_email(request, email)
    user = User.objects.filter(email__iexact=email).first()
    if user is not None:
        record(Action.PASSWORD_RESET_REQUESTED, request=request, target=user)


@transaction.atomic
def set_password(request, user, new_password, *, action):
    """Change a password and log the user out of every API session."""
    user.set_password(new_password)
    user.save(update_fields=["password", "password_changed_at", "last_updated"])
    password_changed(request, user, action=action)


def password_changed(request, user, *, action):
    """Side effects after a password was saved (also used by Django's built-in password views)."""
    emails.revoke_refresh_tokens(user)
    record(action, request=request, target=user)


def profile_updated(request, user, *, old_email, changed_fields):
    """Call after saving the user's own profile edits."""
    if user.email.lower() != old_email.lower():
        user.email_verified = False
        user.save(update_fields=["email_verified", "last_updated"])
        record(Action.EMAIL_CHANGED, request=request, target=user)
        emails.send_verification_email(request, user)
    elif changed_fields:
        record(Action.PROFILE_UPDATED, request=request, target=user, fields=sorted(changed_fields))


@transaction.atomic
def delete_own_account(request, user):
    user.delete()  # soft delete
    emails.revoke_refresh_tokens(user)
    record(Action.ACCOUNT_DELETED, request=request, actor=user, target=user)


def api_logged_out(request, user):
    record(Action.LOGGED_OUT, request=request, actor=user, target=user, channel="api")


# ---------------------------------------------------------------------------
# Staff user management
# ---------------------------------------------------------------------------

class CannotDeleteSelf(Exception):
    pass


def can_manage(actor, target):
    """Staff can manage regular users; only superusers can manage superusers.

    Without this, any staff member could reset a superuser's password and take over the account.
    """
    return actor.is_superuser or not target.is_superuser


def staff_created_user(request, user):
    record(Action.USER_CREATED, request=request, target=user)


@transaction.atomic
def staff_updated_user(request, user, *, changed_fields, password_changed=False):
    """Call after a staff member saved changes to another user."""
    if password_changed or ("is_active" in changed_fields and not user.is_active):
        emails.revoke_refresh_tokens(user)
    fields = sorted(set(changed_fields) - {"password"})
    record(Action.USER_UPDATED, request=request, target=user, fields=fields, password_changed=password_changed)


@transaction.atomic
def staff_delete_user(request, user):
    if user.pk == request.user.pk:
        raise CannotDeleteSelf("You cannot delete your own account here.")
    user.delete()  # soft delete
    emails.revoke_refresh_tokens(user)
    record(Action.USER_DELETED, request=request, target=user)


@transaction.atomic
def staff_restore_user(request, user):
    user.undelete()
    record(Action.USER_RESTORED, request=request, target=user)
