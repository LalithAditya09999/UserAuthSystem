import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone


class EmailLoginCode(models.Model):
    """One emailed sign-in: a 6-digit code and a link, both single-use and short-lived.

    Only a keyed hash of the code is stored.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="email_login_codes")
    code_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    attempts = models.PositiveSmallIntegerField(default=0)

    class Meta:
        indexes = [models.Index(fields=["user", "-created_at"], name="magic_user_created_idx")]

    def __str__(self):
        return f"Email sign-in for {self.user}"

    @property
    def is_usable(self):
        return self.used_at is None and self.expires_at > timezone.now()
