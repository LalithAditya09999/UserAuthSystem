from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models


class SiteFeatures(models.Model):
    """An app owner's switchboard: which login features their app (tenant) offers.

    One row per tenant. Read it through `features.registry`, which caches it.
    """

    tenant = models.OneToOneField("tenants.Tenant", on_delete=models.CASCADE, related_name="features")

    # Ways to sign in
    password_login = models.BooleanField(
        default=True, help_text="Username + password on the login page and POST /api/auth/login/."
    )
    magic_login = models.BooleanField(
        default=False, help_text="Passwordless: emailed one-time sign-in link and 6-digit code."
    )
    passkeys = models.BooleanField(
        default=False, help_text="Fingerprint / Face ID / Windows Hello / security keys (WebAuthn)."
    )
    google = models.BooleanField(
        default=False, help_text="'Continue with Google'. Needs GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET."
    )

    # Account policies
    registration = models.BooleanField(default=True, help_text="Anyone can create an account.")
    email_verification = models.BooleanField(
        default=True, help_text="New accounts stay inactive until the emailed link is used."
    )
    totp = models.BooleanField(
        default=False, help_text="Users can protect their account with an authenticator app (2FA)."
    )
    totp_required_for_staff = models.BooleanField(
        default=False, help_text="Staff must set up 2FA before using the management pages."
    )

    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        verbose_name = verbose_name_plural = "login features"

    def __str__(self):
        return f"Login features of {self.tenant}"

    def clean(self):
        errors = {}
        if not (self.password_login or self.magic_login):
            # Passkeys and Google can't be the only way in: users who lose their device or
            # Google account need a recovery path, and new passkeys are added after signing in.
            errors["password_login"] = "Keep password login or email sign-in on, so users can always recover access."
        if self.totp_required_for_staff and not self.totp:
            errors["totp_required_for_staff"] = "Turn on authenticator-app 2FA first."
        if self.google and not settings.GOOGLE_CLIENT_ID:
            errors["google"] = "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in the environment first."
        if errors:
            raise ValidationError(errors)
