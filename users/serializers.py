from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers

from accounts.serializers import UniqueIncludingDeletedMixin

User = get_user_model()


class AdminUserSerializer(UniqueIncludingDeletedMixin, serializers.ModelSerializer):
    """Full user record for staff. Password is optional and write-only."""

    password = serializers.CharField(write_only=True, required=False, allow_blank=False)

    class Meta:
        model = User
        fields = [
            "id", "username", "email", "email_verified", "password", "first_name", "last_name",
            "gender", "phone_number", "is_active", "is_staff", "date_joined", "last_login", "last_updated", "deleted",
        ]
        read_only_fields = ["id", "date_joined", "last_login", "last_updated", "deleted"]

    def validate_is_staff(self, value):
        current = self.instance.is_staff if self.instance is not None else False
        if value != current and not self.context["request"].user.is_superuser:
            raise serializers.ValidationError("Only a superuser can grant or remove staff access.")
        return value

    def validate_password(self, value):
        validate_password(value, user=self.instance)
        return value

    def create(self, validated_data):
        # No password -> unusable password; the user can't log in until one is set.
        # Staff-created accounts skip email verification (an admin vouches for them).
        validated_data.setdefault("email_verified", True)
        return User.objects.create_user(**validated_data)

    def update(self, instance, validated_data):
        password = validated_data.pop("password", None)
        instance = super().update(instance, validated_data)
        if password:
            instance.set_password(password)
            instance.save(update_fields=["password", "password_changed_at", "last_updated"])
        return instance
