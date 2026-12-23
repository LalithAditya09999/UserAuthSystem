import uuid

from django.conf import settings
from django.contrib.auth.models import AbstractUser, UserManager
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.core.validators import RegexValidator
from django.db import models
from django.db.models.functions import Lower
from django.utils import timezone
from safedelete.managers import SafeDeleteAllManager, SafeDeleteDeletedManager, SafeDeleteManager
from safedelete.models import SOFT_DELETE, SafeDeleteModel

from tenants.context import current_pool_id, current_pool_tenant


class TenantScopedMixin:
    """Scope every query to the current request's tenant (see tenants.context).

    This is what isolates the per-app user pools: login, JWT and session lookups, password
    resets, uniqueness checks… all go through these managers, so a user of app A simply
    doesn't exist while serving app B. Outside a request (no tenant set) queries are unscoped.
    """

    def get_queryset(self):
        queryset = super().get_queryset()
        pool_id = current_pool_id()
        return queryset.filter(tenant_id=pool_id) if pool_id is not None else queryset


class SafeDeleteUserManager(TenantScopedMixin, SafeDeleteManager, UserManager):
    """Django's UserManager (create_user, get_by_natural_key, ...), scoped to the current tenant,
    hiding soft-deleted users (so they can't log in). `User.all_objects` / `deleted_objects`
    reach deleted users; `User.platform_objects` sees every tenant (platform admin only)."""

    def create_superuser(self, username, email=None, password=None, **extra_fields):
        extra_fields.setdefault("email_verified", True)
        return super().create_superuser(username, email, password, **extra_fields)


class AllUsersManager(TenantScopedMixin, SafeDeleteAllManager):
    pass


class DeletedUsersManager(TenantScopedMixin, SafeDeleteDeletedManager):
    pass


phone_validator = RegexValidator(
    regex=r"^\+?\d{7,15}$",
    message="Enter a valid phone number: 7-15 digits, optionally starting with +.",
)


class User(SafeDeleteModel, AbstractUser):
    """Single user model combining authentication and the user-details CRUD fields."""

    class Gender(models.TextChoices):
        MALE = "M", "Male"
        FEMALE = "F", "Female"
        OTHER = "O", "Other"
        UNSPECIFIED = "U", "Prefer not to say"

    _safedelete_policy = SOFT_DELETE

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # The tenant owning the user pool this account lives in (apps may share one pool: single sign-on).
    tenant = models.ForeignKey("tenants.Tenant", on_delete=models.PROTECT, related_name="users")
    # Unique per tenant (see Meta.constraints), not globally: each app has its own user pool.
    username = models.CharField(
        "username", max_length=150, validators=[UnicodeUsernameValidator()],
        help_text="Required. 150 characters or fewer. Letters, digits and @/./+/-/_ only.",
    )
    email = models.EmailField("email address")
    # Self-registered users start inactive and become active once this is set via the emailed link.
    email_verified = models.BooleanField(default=False)
    gender = models.CharField(max_length=1, choices=Gender.choices, default=Gender.UNSPECIFIED)
    # Stored as text: phone numbers overflow integer columns and can have a leading +.
    phone_number = models.CharField(max_length=16, blank=True, validators=[phone_validator])
    password_changed_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_updated = models.DateTimeField(auto_now=True)

    objects = SafeDeleteUserManager()
    all_objects = AllUsersManager()
    deleted_objects = DeletedUsersManager()
    platform_objects = SafeDeleteAllManager()  # every tenant, incl. deleted: platform admin only

    REQUIRED_FIELDS = ["email"]

    class Meta(AbstractUser.Meta):
        swappable = "AUTH_USER_MODEL"
        default_manager_name = "objects"
        ordering = ["-last_updated"]
        constraints = [
            # Enforced by the database, per tenant: "Alice" / "alice" can't both exist in one app
            # even under a race, soft-deleted rows still hold their email/username, and the same
            # email can exist independently in two different apps.
            models.UniqueConstraint("tenant", Lower("email"), name="accounts_user_tenant_email_ci_unique"),
            models.UniqueConstraint("tenant", Lower("username"), name="accounts_user_tenant_username_ci_unique"),
        ]
        indexes = [
            models.Index(fields=["-last_updated"], name="accounts_user_updated_idx"),
            models.Index(fields=["deleted"], name="accounts_user_deleted_idx"),
        ]

    def __str__(self):
        return f"{self.username} <{self.email}>"

    def save(self, *args, **kwargs):
        if self.email:
            self.email = self.email.strip().lower()
        if self.tenant_id is None:
            # New users join the user pool of the current request's app (the platform's otherwise).
            self.tenant = current_pool_tenant()
        super().save(*args, **kwargs)

    def set_password(self, raw_password):
        super().set_password(raw_password)
        self.password_changed_at = timezone.now()


class AuditEvent(models.Model):
    """Append-only record of security-relevant events (logins, password changes, admin actions)."""

    class Action(models.TextChoices):
        REGISTERED = "registered", "Registered"
        EMAIL_VERIFIED = "email_verified", "Email verified"
        EMAIL_CHANGED = "email_changed", "Email changed"
        LOGIN_SUCCEEDED = "login_succeeded", "Login succeeded"
        LOGIN_FAILED = "login_failed", "Login failed"
        LOCKED_OUT = "locked_out", "Locked out"
        LOGGED_OUT = "logged_out", "Logged out"
        PASSWORD_CHANGED = "password_changed", "Password changed"
        PASSWORD_RESET_REQUESTED = "password_reset_requested", "Password reset requested"
        PASSWORD_RESET = "password_reset", "Password reset"
        PROFILE_UPDATED = "profile_updated", "Profile updated"
        ACCOUNT_DELETED = "account_deleted", "Account deleted (self)"
        USER_CREATED = "user_created", "User created (staff)"
        USER_UPDATED = "user_updated", "User updated (staff)"
        USER_DELETED = "user_deleted", "User deleted (staff)"
        USER_RESTORED = "user_restored", "User restored (staff)"
        FEATURES_CHANGED = "features_changed", "Login features changed"
        EMAIL_LOGIN_REQUESTED = "email_login_requested", "Email sign-in requested"
        MFA_ENABLED = "mfa_enabled", "2FA enabled"
        MFA_DISABLED = "mfa_disabled", "2FA disabled"
        MFA_FAILED = "mfa_failed", "2FA code rejected"
        BACKUP_CODE_USED = "backup_code_used", "Backup code used"
        BACKUP_CODES_REGENERATED = "backup_codes_regenerated", "Backup codes regenerated"
        PASSKEY_ADDED = "passkey_added", "Passkey added"
        PASSKEY_REMOVED = "passkey_removed", "Passkey removed"
        SOCIAL_LINKED = "social_linked", "Social account linked"
        APP_SIGN_IN = "app_sign_in", "Signed in to a connected app"
        APP_DISCONNECTED = "app_disconnected", "Connected app disconnected (by user)"
        APP_REGISTERED = "app_registered", "Connected app registered"
        APP_UPDATED = "app_updated", "Connected app changed"
        APP_REMOVED = "app_removed", "Connected app removed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    tenant = models.ForeignKey(
        "tenants.Tenant", null=True, blank=True, on_delete=models.SET_NULL, related_name="audit_events"
    )
    action = models.CharField(max_length=40, choices=Action.choices)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="audit_actions", help_text="Who performed the action (empty for anonymous).",
    )
    target = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="audit_events", help_text="Whose account the action affected.",
    )
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    request_id = models.CharField(max_length=64, blank=True)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["-created_at"], name="audit_created_idx"),
            models.Index(fields=["target", "-created_at"], name="audit_target_idx"),
            models.Index(fields=["action", "-created_at"], name="audit_action_idx"),
        ]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.action}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("Audit events are append-only and cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("Audit events are append-only and cannot be deleted.")
