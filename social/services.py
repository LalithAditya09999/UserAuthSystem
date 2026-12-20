"""Matching a verified Google identity to a local account."""

import re

from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone

from accounts.audit import Action, record
from features.registry import is_enabled
from tenants.context import current_pool_tenant

from .models import SocialAccount

User = get_user_model()


class SocialLoginError(Exception):
    pass


@transaction.atomic
def user_for_google(request, claims):
    """The local user for these (already verified) Google claims, linking or creating one if allowed.

    Safety rules:
    - An existing link (provider + sub) always wins.
    - Link to an existing account by email only if Google says the email is verified AND the local
      account's email is verified too — otherwise someone could pre-register a victim's address
      and later take over the Google login, or vice versa.
    - Create a new account only if registration is switched on.
    """
    sub, email = claims["sub"], (claims.get("email") or "").lower()
    google_verified = bool(claims.get("email_verified"))

    tenant = current_pool_tenant()  # Google links live in the user pool, like the accounts
    link = SocialAccount.objects.select_related("user").filter(tenant=tenant, provider="google", uid=sub).first()
    if link is not None:
        user = link.user
        if not user.is_active or user.deleted is not None:
            raise SocialLoginError("This account is disabled.")
        link.last_login_at = timezone.now()
        link.save(update_fields=["last_login_at"])
        return user

    if not email or not google_verified:
        raise SocialLoginError("Your Google account's email address isn't verified.")

    user = User.all_objects.filter(email__iexact=email).first()
    if user is not None:
        if user.deleted is not None or not user.is_active and user.email_verified:
            raise SocialLoginError("This account is disabled.")
        if not user.email_verified:
            raise SocialLoginError(
                "An account with this email exists but isn't verified yet. Verify it first, then use Google."
            )
    else:
        if not is_enabled("registration"):
            raise SocialLoginError("New sign-ups are closed.")
        user = User(
            username=_unique_username(email),
            email=email,
            first_name=claims.get("given_name", "")[:150],
            last_name=claims.get("family_name", "")[:150],
            email_verified=True,
            is_active=True,
        )
        user.set_unusable_password()
        user.save()
        record(Action.REGISTERED, request=request, actor=user, target=user, via="google")

    SocialAccount.objects.create(
        tenant=tenant, user=user, provider="google", uid=sub, email=email, last_login_at=timezone.now()
    )
    record(Action.SOCIAL_LINKED, request=request, target=user, provider="google")
    return user


def _unique_username(email):
    base = re.sub(r"[^\w.@+-]", "", email.split("@")[0])[:30] or "user"
    candidate, n = base, 1
    while User.all_objects.filter(username__iexact=candidate).exists():
        n += 1
        candidate = f"{base}{n}"
    return candidate
