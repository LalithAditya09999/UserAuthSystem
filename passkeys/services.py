"""Passkeys (WebAuthn): registering a device and signing in with it.

Challenges travel in a signed, short-lived token (works for browsers and API clients alike)
and are single-use, enforced through the shared cache.
"""

import json

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import signing
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from accounts.audit import Action, record

from .models import Passkey

User = get_user_model()

CHALLENGE_SALT = "passkeys.challenge"
CHALLENGE_SECONDS = 5 * 60
REGISTER, LOGIN = "register", "login"


class PasskeyError(Exception):
    pass


# ---------------------------------------------------------------------------
# Challenges
# ---------------------------------------------------------------------------

def _challenge_token(purpose, challenge, user=None):
    return signing.dumps(
        {"purpose": purpose, "challenge": bytes_to_base64url(challenge), "user": str(user.pk) if user else None},
        salt=CHALLENGE_SALT,
    )


def _redeem_challenge(token, purpose, user=None):
    try:
        data = signing.loads(token, salt=CHALLENGE_SALT, max_age=CHALLENGE_SECONDS)
    except signing.BadSignature as exc:
        raise PasskeyError("This request expired. Please try again.") from exc
    if data["purpose"] != purpose or data["user"] != (str(user.pk) if user else None):
        raise PasskeyError("Invalid request.")
    if not cache.add(f"passkey-challenge-used:{data['challenge']}", True, CHALLENGE_SECONDS):
        raise PasskeyError("This request was already used. Please try again.")
    return base64url_to_bytes(data["challenge"])


def _options_dict(options):
    return json.loads(options_to_json(options))


# ---------------------------------------------------------------------------
# Registration (signed-in user adds a passkey)
# ---------------------------------------------------------------------------

def registration_options(user):
    options = generate_registration_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        rp_name=settings.WEBAUTHN_RP_NAME,
        user_id=user.pk.bytes,
        user_name=user.username,
        user_display_name=user.get_full_name() or user.email,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,  # discoverable: sign in without typing a username
            user_verification=UserVerificationRequirement.REQUIRED,  # fingerprint / face / PIN
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(pk.credential_id)) for pk in user.passkeys.all()
        ],
    )
    return {"options": _options_dict(options), "token": _challenge_token(REGISTER, options.challenge, user)}


def register(request, user, credential, token, name="Passkey"):
    challenge = _redeem_challenge(token, REGISTER, user)
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGIN,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
        raise PasskeyError("The passkey couldn't be verified.") from exc
    transports = [t for t in (credential.get("response") or {}).get("transports", []) if t in _TRANSPORTS]
    passkey = Passkey.objects.create(
        user=user,
        name=(name or "Passkey").strip()[:64] or "Passkey",
        credential_id=bytes_to_base64url(verified.credential_id),
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        transports=transports,
        backed_up=verified.credential_backed_up,
    )
    record(Action.PASSKEY_ADDED, request=request, target=user, passkey=passkey.name)
    return passkey


_TRANSPORTS = {t.value for t in AuthenticatorTransport}


def remove(request, user, passkey_id):
    deleted, _ = Passkey.objects.filter(user=user, pk=passkey_id).delete()
    if deleted:
        record(Action.PASSKEY_REMOVED, request=request, target=user)
    return bool(deleted)


# ---------------------------------------------------------------------------
# Sign-in (no username needed: the device offers the user's passkeys)
# ---------------------------------------------------------------------------

def authentication_options():
    options = generate_authentication_options(
        rp_id=settings.WEBAUTHN_RP_ID, user_verification=UserVerificationRequirement.REQUIRED
    )
    return {"options": _options_dict(options), "token": _challenge_token(LOGIN, options.challenge)}


@transaction.atomic
def authenticate(credential, token):
    """The user who owns this (verified) passkey assertion. Raises PasskeyError."""
    challenge = _redeem_challenge(token, LOGIN)
    credential_id = (credential or {}).get("id") or ""
    # Only passkeys of the current app's users (User.objects is tenant-scoped).
    passkey = (
        Passkey.objects.select_for_update()
        .filter(credential_id=credential_id, user__in=User.objects.all())
        .first()
    )
    if passkey is None:
        raise PasskeyError("This passkey isn't registered here.")
    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGIN,
            credential_public_key=bytes(passkey.public_key),
            credential_current_sign_count=passkey.sign_count,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
        raise PasskeyError("The passkey couldn't be verified.") from exc
    user = User.objects.filter(pk=passkey.user_id, is_active=True).first()
    if user is None:
        raise PasskeyError("This account is disabled.")
    passkey.sign_count = verified.new_sign_count
    passkey.backed_up = verified.credential_backed_up
    passkey.last_used_at = timezone.now()
    passkey.save(update_fields=["sign_count", "backed_up", "last_used_at"])
    return user
