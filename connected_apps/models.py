import re
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from oauth2_provider.models import AbstractApplication

from .keys import signing_jwk

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
# Mobile apps use a reverse-domain scheme they own (RFC 8252): com.example.app:/callback.
# Requiring the dot also rules out javascript:, data:, file: and friends.
APP_SCHEME = re.compile(r"^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$")


def validate_redirect_uri(uri, *, public):
    """https anywhere, http only on this machine, or a mobile app's own scheme."""
    parts = urlsplit(uri)
    if parts.fragment or "*" in uri:
        raise ValidationError(f"{uri}: wildcards and #fragments aren't allowed.")
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS:
        return
    if public and APP_SCHEME.match(parts.scheme):
        return
    raise ValidationError(f"{uri}: use https:// (http:// only works for localhost).")


class ConnectedApp(AbstractApplication):
    """An app that offers "Sign in with…" this service (an OAuth2 / OpenID Connect client).

    It belongs to one tenant: the people who can sign in to it are that tenant's user pool.
    Only the authorization-code flow with PKCE is available.
    """

    tenant = models.ForeignKey("tenants.Tenant", on_delete=models.CASCADE, related_name="connected_apps")
    is_active = models.BooleanField(default=True, help_text="Switch off to stop all sign-ins and tokens at once.")

    class Meta(AbstractApplication.Meta):
        verbose_name = "connected app"
        ordering = ["name"]

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        self.authorization_grant_type = self.GRANT_AUTHORIZATION_CODE
        self.algorithm = self.RS256_ALGORITHM
        super().save(*args, **kwargs)

    def clean(self):
        # Replaces the library's checks: it wants the signing key in settings, ours is in the database.
        errors = {}
        for field, required in (("redirect_uris", True), ("post_logout_redirect_uris", False)):
            uris = getattr(self, field).split()
            if required and not uris:
                errors[field] = "Add at least one address."
            for uri in uris:
                try:
                    validate_redirect_uri(uri, public=self.client_type == self.CLIENT_PUBLIC)
                except ValidationError as exc:
                    errors.setdefault(field, []).extend(exc.messages)
        if errors:
            raise ValidationError(errors)

    def get_allowed_schemes(self):
        uris = f"{self.redirect_uris} {self.post_logout_redirect_uris}".split()
        return sorted({urlsplit(uri).scheme for uri in uris})

    def is_usable(self, request):
        return self.is_active and self.tenant.is_active

    @property
    def jwk_key(self):
        return signing_jwk()


class SigningKey(models.Model):
    """RSA key for ID tokens (RS256, the one algorithm every OpenID Connect client supports).

    Created automatically on first use. The private half is encrypted at rest and erased when
    the key is retired; the public half stays published so tokens already issued still verify.
    """

    kid = models.CharField(max_length=64, unique=True)
    private_key_encrypted = models.TextField(blank=True)
    public_jwk = models.JSONField()
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["is_active"], condition=models.Q(is_active=True), name="connected_apps_one_active_key"
            ),
        ]

    def __str__(self):
        return self.kid


class AppConsent(models.Model):
    """A user's sign-ins to a connected app, and what they agreed to share with it."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="app_consents")
    app = models.ForeignKey(ConnectedApp, on_delete=models.CASCADE, related_name="consents")
    # Only what the user explicitly allowed; stays empty for trusted apps, which never ask.
    scopes = models.JSONField(default=list, blank=True)
    first_used_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_used_at"]
        constraints = [models.UniqueConstraint(fields=["user", "app"], name="connected_apps_one_consent")]

    def __str__(self):
        return f"{self.user} → {self.app}"
