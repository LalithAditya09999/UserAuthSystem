import uuid

from django.conf import settings
from django.db import models


class SocialAccount(models.Model):
    """A Google (or future provider) identity linked to a local user, keyed by the provider's stable `sub`."""

    class Provider(models.TextChoices):
        GOOGLE = "google", "Google"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="social_accounts")
    provider = models.CharField(max_length=20, choices=Provider.choices)
    uid = models.CharField(max_length=255, help_text="The provider's permanent user id (`sub`).")
    email = models.EmailField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_login_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["provider", "uid"], name="social_provider_uid_unique")]

    def __str__(self):
        return f"{self.get_provider_display()} account of {self.user}"
