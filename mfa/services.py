"""Authenticator-app (TOTP) 2FA: setup, verification with replay protection, backup codes."""

import secrets

import pyotp
import segno
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from accounts.audit import Action, record
from accounts.crypto import decrypt, encrypt, keyed_hash, same
from features.registry import is_enabled

from .models import BackupCode, TOTPDevice

BACKUP_CODE_COUNT = 10
VALID_WINDOW = 1  # accept the previous / next 30s step too, for clock drift


def has_totp(user):
    return user.is_authenticated and TOTPDevice.objects.filter(user=user).exists()


def staff_needs_mfa(user):
    """True when the owner requires 2FA for staff and this staff member hasn't set it up."""
    return is_enabled("totp_required_for_staff") and user.is_staff and not has_totp(user)


# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

def new_secret():
    return pyotp.random_base32()


def provisioning_uri(user, secret):
    return pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=settings.WEBAUTHN_RP_NAME)


def qr_data_uri(uri):
    return segno.make(uri, error="m").svg_data_uri(scale=5, border=2)


@transaction.atomic
def confirm_setup(request, user, secret, code):
    """Save the device if `code` matches the new secret. Returns the plain backup codes (shown once), or None."""
    totp = pyotp.TOTP(secret)
    if not totp.verify(str(code).strip(), valid_window=VALID_WINDOW):
        return None
    TOTPDevice.objects.update_or_create(
        user=user,
        defaults={"secret_encrypted": encrypt(secret), "last_used_step": totp.timecode(timezone.now())},
    )
    codes = _replace_backup_codes(user)
    record(Action.MFA_ENABLED, request=request, target=user)
    return codes


@transaction.atomic
def disable(request, user):
    TOTPDevice.objects.filter(user=user).delete()
    BackupCode.objects.filter(user=user).delete()
    record(Action.MFA_DISABLED, request=request, target=user)


def regenerate_backup_codes(request, user):
    codes = _replace_backup_codes(user)
    record(Action.BACKUP_CODES_REGENERATED, request=request, target=user)
    return codes


def _replace_backup_codes(user):
    BackupCode.objects.filter(user=user).delete()
    codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}".upper() for _ in range(BACKUP_CODE_COUNT)]
    BackupCode.objects.bulk_create(BackupCode(user=user, code_hash=_backup_hash(user, c)) for c in codes)
    return codes


def _backup_hash(user, code):
    return keyed_hash("backup-code", user.pk, code.strip().upper().replace(" ", ""))


def remaining_backup_codes(user):
    return BackupCode.objects.filter(user=user, used_at__isnull=True).count()


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

@transaction.atomic
def verify(request, user, code):
    """True if `code` is a current authenticator code or an unused backup code. Audits failures."""
    code = str(code or "").strip().replace(" ", "")
    if code.isdigit() and len(code) == 6 and _verify_totp(user, code):
        return True
    if not code.isdigit() and _use_backup_code(request, user, code):
        return True
    record(Action.MFA_FAILED, request=request, target=user)
    return False


def _verify_totp(user, code):
    device = TOTPDevice.objects.select_for_update().filter(user=user).first()
    if device is None:
        return False
    totp = pyotp.TOTP(decrypt(device.secret_encrypted))
    now = timezone.now()
    current_step = totp.timecode(now)
    for offset in range(-VALID_WINDOW, VALID_WINDOW + 1):
        step = current_step + offset
        if step > device.last_used_step and same(totp.generate_otp(step), code):
            device.last_used_step = step
            device.last_used_at = now
            device.save(update_fields=["last_used_step", "last_used_at"])
            return True
    return False


def _use_backup_code(request, user, code):
    wanted = _backup_hash(user, code)
    for backup in BackupCode.objects.select_for_update().filter(user=user, used_at__isnull=True):
        if same(backup.code_hash, wanted):
            backup.used_at = timezone.now()
            backup.save(update_fields=["used_at"])
            record(Action.BACKUP_CODE_USED, request=request, target=user, remaining=remaining_backup_codes(user))
            return True
    return False
