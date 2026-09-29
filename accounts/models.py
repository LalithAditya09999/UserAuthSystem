import uuid

from django.contrib.auth.models import AbstractUser, UserManager
from django.core.validators import RegexValidator
from django.db import models
from safedelete.managers import SafeDeleteManager
from safedelete.models import SOFT_DELETE, SafeDeleteModel


class SafeDeleteUserManager(SafeDeleteManager, UserManager):
    """Django's UserManager (create_user, get_by_natural_key, ...) that hides soft-deleted users.

    Because this is the default manager, soft-deleted users cannot log in
    (session or JWT) and never appear in normal queries.
    Use `User.all_objects` / `User.deleted_objects` to reach them.
    """

    def create_superuser(self, username, email=None, password=None, **extra_fields):
        extra_fields.setdefault("email_verified", True)
        return super().create_superuser(username, email, password, **extra_fields)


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
    email = models.EmailField("email address", unique=True)
    # Self-registered users start inactive and become active once this is set via the emailed link.
    email_verified = models.BooleanField(default=False)
    gender = models.CharField(max_length=1, choices=Gender.choices, default=Gender.UNSPECIFIED)
    # Stored as text: phone numbers overflow integer columns and can have a leading +.
    phone_number = models.CharField(max_length=16, blank=True, validators=[phone_validator])
    last_updated = models.DateTimeField(auto_now=True)

    objects = SafeDeleteUserManager()

    REQUIRED_FIELDS = ["email"]

    class Meta(AbstractUser.Meta):
        swappable = "AUTH_USER_MODEL"
        default_manager_name = "objects"
        ordering = ["-last_updated"]

    def __str__(self):
        return f"{self.username} <{self.email}>"
