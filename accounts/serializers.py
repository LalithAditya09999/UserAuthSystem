from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from rest_framework import exceptions, serializers
from rest_framework_simplejwt.exceptions import AuthenticationFailed as JWTAuthenticationFailed
from rest_framework_simplejwt.serializers import TokenObtainSerializer

from . import services
from .emails import is_unverified_with_valid_password

User = get_user_model()


class UniqueIncludingDeletedMixin:
    """Username/email must be unique across *all* rows, including soft-deleted ones.

    DRF's built-in UniqueValidator uses the default manager, which hides
    soft-deleted users, so it would let a duplicate through to the database.
    """

    def _check_unique(self, field, value):
        lookup = {f"{field}__iexact": value}
        qs = User.all_objects.filter(**lookup)
        if self.instance is not None:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise serializers.ValidationError(f"A user with this {field} already exists.")
        return value

    def validate_username(self, value):
        return self._check_unique("username", value)

    def validate_email(self, value):
        return self._check_unique("email", value.lower())


class UserSerializer(UniqueIncludingDeletedMixin, serializers.ModelSerializer):
    """A user's own profile (read + self-update)."""

    class Meta:
        model = User
        fields = [
            "id", "username", "email", "email_verified", "first_name", "last_name",
            "gender", "phone_number", "is_staff", "date_joined", "last_login", "last_updated",
        ]
        read_only_fields = ["id", "email_verified", "is_staff", "date_joined", "last_login", "last_updated"]


class RegisterSerializer(UniqueIncludingDeletedMixin, serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, style={"input_type": "password"})

    class Meta:
        model = User
        fields = ["id", "username", "email", "password", "first_name", "last_name", "gender", "phone_number"]
        read_only_fields = ["id"]

    def validate(self, attrs):
        # Run Django's password validators against the would-be user.
        validate_password(attrs["password"], user=User(**{k: v for k, v in attrs.items() if k != "password"}))
        return attrs

    def create(self, validated_data):
        password = validated_data.pop("password")
        user = User(**validated_data)
        user.set_password(password)
        # Saved inactive; activated by the emailed verification link.
        return services.register_user(self.context["request"], user)


class RegisterResponseSerializer(serializers.Serializer):
    detail = serializers.CharField()
    user = UserSerializer()


class LoginSerializer(TokenObtainSerializer):
    """Checks username + password (with django-axes lockout) and returns the user.

    Tokens (or a 2FA challenge) are produced by accounts.login_flow, not here.
    """

    def validate(self, attrs):
        request = self.context["request"]
        try:
            super().validate(attrs)
        except exceptions.AuthenticationFailed as exc:
            # Axes flags the (DRF) request when this username+IP is locked out. Answer 429
            # and do NOT check the password below, or the lockout could be side-stepped.
            if getattr(request, "axes_locked_out", False):
                raise exceptions.Throttled(
                    detail="Too many failed login attempts. Try again later or reset your password."
                ) from exc
            if is_unverified_with_valid_password(attrs.get(self.username_field), attrs.get("password")):
                # SimpleJWT's variant puts {"detail", "code"} in the body so clients can branch on the code.
                raise JWTAuthenticationFailed(
                    "Email address not verified. Check your inbox or request a new verification link.",
                    code="email_not_verified",
                ) from exc
            raise
        return {"user": self.user}


class LoginResponseSerializer(serializers.Serializer):
    """Either a token pair, or `mfa_required` + `mfa_token` to send to /api/auth/2fa/verify/."""

    refresh = serializers.CharField(required=False)
    access = serializers.CharField(required=False)
    mfa_required = serializers.BooleanField(required=False)
    mfa_token = serializers.CharField(required=False)
    detail = serializers.CharField(required=False)


class DetailSerializer(serializers.Serializer):
    detail = serializers.CharField()


class TokenPairResponseSerializer(DetailSerializer):
    refresh = serializers.CharField()
    access = serializers.CharField()


class EmailSerializer(serializers.Serializer):
    email = serializers.EmailField()


class UidTokenSerializer(serializers.Serializer):
    uid = serializers.CharField()
    token = serializers.CharField()


class PasswordResetConfirmSerializer(UidTokenSerializer):
    new_password = serializers.CharField(write_only=True)


class ChangePasswordSerializer(serializers.Serializer):
    old_password = serializers.CharField(write_only=True)
    new_password = serializers.CharField(write_only=True)

    def validate_old_password(self, value):
        if not self.context["request"].user.check_password(value):
            raise serializers.ValidationError("Current password is incorrect.")
        return value

    def validate_new_password(self, value):
        validate_password(value, user=self.context["request"].user)
        return value


class LogoutSerializer(serializers.Serializer):
    refresh = serializers.CharField()
