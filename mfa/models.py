import uuid

from django.conf import settings
from django.db import models


class TOTPDevice(models.Model):
    """A confirmed authenticator app. The seed is encrypted at rest (accounts.crypto)."""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="totp_device")
    secret_encrypted = models.TextField()
    # Last accepted 30-second time step: a code can't be used twice (replay protection).
    last_used_step = models.BigIntegerField(default=0)
    confirmed_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "authenticator app"

    def __str__(self):
        return f"Authenticator for {self.user}"


class BackupCode(models.Model):
    """Single-use recovery codes, stored only as keyed hashes."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="backup_codes")
    code_hash = models.CharField(max_length=64)
    used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [models.Index(fields=["user", "used_at"], name="mfa_backup_user_idx")]

    def __str__(self):
        return f"Backup code for {self.user}"
