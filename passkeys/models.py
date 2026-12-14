import uuid

from django.conf import settings
from django.db import models


class Passkey(models.Model):
    """A WebAuthn credential. Only the public key is stored; the private key never leaves the device."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="passkeys")
    name = models.CharField(max_length=64, default="Passkey")
    credential_id = models.CharField(max_length=1024, unique=True, help_text="base64url credential id")
    public_key = models.BinaryField()
    # Authenticators increase this on every use; a counter going backwards suggests a cloned key.
    sign_count = models.PositiveBigIntegerField(default=0)
    transports = models.JSONField(default=list, blank=True)
    backed_up = models.BooleanField(default=False, help_text="Synced passkey (e.g. iCloud Keychain, Google).")
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.name} ({self.user})"
