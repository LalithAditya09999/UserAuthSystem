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

    def validate_password(self, value):
        validate_password(value, user=self.instance)
        return value

    def create(self, validated_data):
        # No password -> unusable password; the user can't log in until one is set.
        return User.objects.create_user(**validated_data)

    def update(self, instance, validated_data):
        password = validated_data.pop("password", None)
        instance = super().update(instance, validated_data)
        if password:
            instance.set_password(password)
            instance.save(update_fields=["password", "last_updated"])
        return instance
