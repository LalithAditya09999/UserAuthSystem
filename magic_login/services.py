"""Passwordless sign-in by email: a one-time link and a 6-digit code (whichever the user prefers)."""

import secrets
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core import signing
from django.core.mail import send_mail
from django.db import transaction
from django.db.models import F, Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from accounts.audit import Action, record
from accounts.crypto import keyed_hash, same
from accounts.security import is_rate_limited
from accounts.services import EMAIL_WINDOW_SECONDS, EMAILS_PER_ADDRESS
from tenants.links import absolute_link

from .models import EmailLoginCode

User = get_user_model()

CODE_LIFETIME = timedelta(minutes=10)
MAX_ATTEMPTS = 5
LINK_SALT = "magic_login.link"


def _eligible_users():
    # Active accounts, plus self-registered accounts that haven't verified yet: signing in
    # through their inbox proves they own the address. Accounts an admin deactivated
    # (email already verified, now inactive) are excluded.
    return User.objects.filter(Q(is_active=True) | Q(is_active=False, email_verified=False))


def _code_hash(login_code_id, code):
    return keyed_hash("email-login", login_code_id, code)


def request_sign_in(request, email):
    """Email a sign-in link + code. Silently does nothing for unknown addresses (no enumeration)."""
    if is_rate_limited("email-login", email, EMAILS_PER_ADDRESS, EMAIL_WINDOW_SECONDS):
        return
    user = _eligible_users().filter(email__iexact=email).first()
    if user is None:
        return
    with transaction.atomic():
        # Only the newest code works.
        EmailLoginCode.objects.filter(user=user, used_at__isnull=True).update(used_at=timezone.now())
        code = f"{secrets.randbelow(10**6):06d}"
        login_code = EmailLoginCode(user=user, expires_at=timezone.now() + CODE_LIFETIME)
        login_code.code_hash = _code_hash(login_code.id, code)
        login_code.save()
    link_token = signing.dumps(str(login_code.id), salt=LINK_SALT)
    context = {
        "user": user,
        "code": code,
        "link": absolute_link(request, reverse("magic_login:confirm", args=[link_token])),
        "minutes": int(CODE_LIFETIME.total_seconds() // 60),
    }
    send_mail(
        render_to_string("emails/magic_login_subject.txt", context).strip(),
        render_to_string("emails/magic_login.txt", context),
        None,
        [user.email],
    )
    record(Action.EMAIL_LOGIN_REQUESTED, request=request, target=user)


@transaction.atomic
def redeem_link(link_token):
    """The user for a valid, unused link (consuming it), or None."""
    try:
        login_code_id = signing.loads(link_token, salt=LINK_SALT, max_age=CODE_LIFETIME.total_seconds())
    except signing.BadSignature:
        return None
    login_code = EmailLoginCode.objects.select_for_update().filter(pk=login_code_id).first()
    if login_code is None or not login_code.is_usable:
        return None
    return _consume(login_code)


@transaction.atomic
def redeem_code(email, code):
    """The user for a correct code (consuming it), or None. Each code allows MAX_ATTEMPTS guesses."""
    code = str(code or "").strip()
    login_code = (
        EmailLoginCode.objects.select_for_update()
        .filter(
            user__in=_eligible_users(),  # tenant-scoped: a code for app A can't sign in to app B
            user__email__iexact=email,
            used_at__isnull=True,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )
    if login_code is None:
        return None
    EmailLoginCode.objects.filter(pk=login_code.pk).update(attempts=F("attempts") + 1)
    login_code.refresh_from_db(fields=["attempts"])
    if login_code.attempts > MAX_ATTEMPTS:
        login_code.used_at = timezone.now()
        login_code.save(update_fields=["used_at"])
        return None
    if not (code.isdigit() and same(login_code.code_hash, _code_hash(login_code.id, code))):
        return None
    return _consume(login_code)


def _consume(login_code):
    login_code.used_at = timezone.now()
    login_code.save(update_fields=["used_at"])
    user = User.objects.filter(pk=login_code.user_id).first()
    if user is not None and not user.email_verified:
        # Receiving the email proves the address: verify (and activate) the account.
        user.email_verified = True
        user.is_active = True
        user.save(update_fields=["email_verified", "is_active", "last_updated"])
    return user
