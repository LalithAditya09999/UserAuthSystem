from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from drf_spectacular.utils import extend_schema
from rest_framework import generics, permissions, serializers, status
from rest_framework.response import Response
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

from . import emails
from .serializers import (
    ChangePasswordSerializer,
    DetailSerializer,
    EmailSerializer,
    LoginSerializer,
    LogoutSerializer,
    PasswordResetConfirmSerializer,
    RegisterResponseSerializer,
    RegisterSerializer,
    UidTokenSerializer,
    UserSerializer,
)

EMAIL_SENT_IF_EXISTS = "If an account matches that email, a message has been sent to it."


@extend_schema(tags=["auth"], responses={201: RegisterResponseSerializer})
class RegisterView(generics.CreateAPIView):
    """Create an account. It stays inactive until the emailed verification link is used."""

    serializer_class = RegisterSerializer
    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth"

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        emails.send_verification_email(request, user)
        return Response(
            {
                "detail": "Account created. Check your email to verify your address before logging in.",
                "user": UserSerializer(user).data,
            },
            status=status.HTTP_201_CREATED,
        )


@extend_schema(tags=["auth"])
class LoginView(TokenObtainPairView):
    """Username + password -> access + refresh tokens."""

    serializer_class = LoginSerializer
    throttle_scope = "auth"


@extend_schema(tags=["auth"])
class RefreshView(TokenRefreshView):
    """Refresh token -> new access token (and a rotated refresh token)."""

    throttle_scope = "auth"


@extend_schema(tags=["auth"], responses={205: None, 400: DetailSerializer})
class LogoutView(generics.GenericAPIView):
    """Blacklist a refresh token so it can't be used again."""

    serializer_class = LogoutSerializer

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            RefreshToken(serializer.validated_data["refresh"]).blacklist()
        except TokenError:
            return Response({"detail": "Token is invalid or already blacklisted."}, status=status.HTTP_400_BAD_REQUEST)
        return Response(status=status.HTTP_205_RESET_CONTENT)


@extend_schema(tags=["profile"])
class MeView(generics.RetrieveUpdateDestroyAPIView):
    """View / edit your own profile; DELETE soft-deletes (deactivates) your own account.

    Changing your email marks it unverified and sends a new verification link.
    """

    serializer_class = UserSerializer

    def get_object(self):
        return self.request.user

    def perform_update(self, serializer):
        old_email = serializer.instance.email
        user = serializer.save()
        if user.email.lower() != old_email.lower():
            user.email_verified = False
            user.save(update_fields=["email_verified", "last_updated"])
            emails.send_verification_email(self.request, user)


@extend_schema(tags=["profile"], responses={200: DetailSerializer})
class ChangePasswordView(generics.GenericAPIView):
    serializer_class = ChangePasswordSerializer

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        request.user.set_password(serializer.validated_data["new_password"])
        request.user.save(update_fields=["password", "last_updated"])
        update_session_auth_hash(request, request.user)
        return Response({"detail": "Password updated."})


# ---------------------------------------------------------------------------
# Email verification
# ---------------------------------------------------------------------------

@extend_schema(tags=["email verification"], responses={200: DetailSerializer, 400: DetailSerializer})
class VerifyEmailView(generics.GenericAPIView):
    """Confirm an email address using the `uid` and `token` from the verification link."""

    serializer_class = UidTokenSerializer
    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if emails.verify_email(serializer.validated_data["uid"], serializer.validated_data["token"]) is None:
            return Response(
                {"detail": "Verification link is invalid, expired or already used."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response({"detail": "Email verified. You can now log in."})


@extend_schema(tags=["email verification"], responses={200: DetailSerializer})
class ResendVerificationView(generics.GenericAPIView):
    """Send a fresh verification link. Always returns 200 so emails can't be enumerated."""

    serializer_class = EmailSerializer
    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        emails.resend_verification_email(request, serializer.validated_data["email"])
        return Response({"detail": EMAIL_SENT_IF_EXISTS})


# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------

@extend_schema(tags=["password reset"], responses={200: DetailSerializer})
class PasswordResetView(generics.GenericAPIView):
    """Email a password-reset link. Always returns 200 so emails can't be enumerated."""

    serializer_class = EmailSerializer
    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        emails.send_password_reset_email(request, serializer.validated_data["email"])
        return Response({"detail": EMAIL_SENT_IF_EXISTS})


@extend_schema(tags=["password reset"], responses={200: DetailSerializer, 400: DetailSerializer})
class PasswordResetConfirmView(generics.GenericAPIView):
    """Set a new password using the `uid` and `token` from the reset link. Logs out all API sessions."""

    serializer_class = PasswordResetConfirmSerializer
    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        user = emails.check_password_reset_token(data["uid"], data["token"])
        if user is None:
            return Response({"detail": "Reset link is invalid or expired."}, status=status.HTTP_400_BAD_REQUEST)
        try:
            validate_password(data["new_password"], user=user)
        except DjangoValidationError as exc:
            raise serializers.ValidationError({"new_password": list(exc.messages)}) from exc
        user.set_password(data["new_password"])
        user.save(update_fields=["password", "last_updated"])
        emails.revoke_refresh_tokens(user)
        return Response({"detail": "Password has been reset. You can now log in."})
