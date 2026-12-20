import uuid

from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models

slug_validator = RegexValidator(
    r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$",
    "Lowercase letters, digits and hyphens (max 40), e.g. 'clinician'. Used in URLs and subdomains.",
)


class Tenant(models.Model):
    """An application that signs its users in through this service (e.g. Clinician, CRM).

    Each app chooses how its accounts work:
    - own user pool (default): completely separate accounts; the same email in two apps is
      two unrelated accounts;
    - shared pool (`user_pool` set): it uses another app's accounts — single sign-on, one
      account for every app sharing that pool.
    The single `is_platform` tenant holds the people who run this service (Django admin).
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    slug = models.SlugField(max_length=40, unique=True, validators=[slug_validator])
    name = models.CharField(max_length=100)
    is_platform = models.BooleanField(default=False, editable=False)
    is_active = models.BooleanField(default=True, help_text="Inactive apps can't be signed in to.")
    user_pool = models.ForeignKey(
        "self", null=True, blank=True, on_delete=models.PROTECT, related_name="sharing_apps",
        help_text="Share accounts with this app (single sign-on). Leave empty for a separate user pool.",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(
                fields=["is_platform"], condition=models.Q(is_platform=True), name="tenants_single_platform"
            ),
        ]

    def __str__(self):
        return self.name

    @property
    def pool_id(self):
        """The tenant whose user pool this app uses (itself, unless it shares another app's)."""
        return self.user_pool_id or self.pk

    @property
    def pool(self):
        return self.user_pool or self

    def clean(self):
        if self.user_pool_id is None:
            return
        if self.user_pool_id == self.pk:
            raise ValidationError({"user_pool": "An app can't share accounts with itself."})
        if self.is_platform or self.user_pool.is_platform:
            raise ValidationError({"user_pool": "Platform admin accounts can't be shared with apps."})
        if self.user_pool.user_pool_id is not None:
            raise ValidationError(
                {"user_pool": f"{self.user_pool} itself shares another app's accounts; pick that app."}
            )
        if self.pk and self.sharing_apps.exists():
            raise ValidationError({"user_pool": "Other apps share this app's accounts, so it must keep its own pool."})
        if self.pk and self.users.exists():
            raise ValidationError(
                {"user_pool": "This app already has its own users; it can't switch to a shared pool."}
            )
