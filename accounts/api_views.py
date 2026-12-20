from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from drf_spectacular.utils import extend_schema
from rest_framework import generics, permissions, serializers, status
from rest_framework.response import Response
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenRefreshView

from features.registry import feature_permission

from . import emails, login_flow, services
from .api_mixins import PublicAuthEndpoint
from .audit import Action
from .jwt_keys import tokens_for
from .serializers import (
    ChangePasswordSerializer,
    DetailSerializer,
    EmailSerializer,
    LoginResponseSerializer,
    LoginSerializer,
    LogoutSerializer,
    PasswordResetConfirmSerializer,
    RegisterResponseSerializer,
    RegisterSerializer,
    TokenPairResponseSerializer,
    UidTokenSerializer,
    UserSerializer,
)

EMAIL_SENT_IF_EXISTS = "If an account matches that email, a message has been sent to it."


@extend_schema(tags=["auth"], responses={201: RegisterResponseSerializer})
class RegisterView(generics.CreateAPIView):
    """Create an account. With email verification on, it stays inactive until the emailed link is used."""

    serializer_class = RegisterSerializer
    permission_classes = [feature_permission("registration")]
    throttle_scope = "auth"

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()  # services.register_user: saves inactive, audits, emails the link
        return Response(
            {
                "detail": (
                    "Account created. You can now log in."
                    if user.is_active
                    else "Account created. Check your email to verify your address before logging in."
                ),
                "user": UserSerializer(user).data,
            },
            status=status.HTTP_201_CREATED,
        )


@extend_schema(tags=["auth"], responses={200: LoginResponseSerializer})
class LoginView(PublicAuthEndpoint, generics.GenericAPIView):
    """Username + password -> access + refresh tokens, or a 2FA challenge if the account uses 2FA."""

    serializer_class = LoginSerializer
    permission_classes = [feature_permission("password_login")]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.validated_data["user"]
        return Response(login_flow.api_login(request, user, login_flow.PASSWORD))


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
        services.api_logged_out(request, request.user)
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
        user = serializer.instance
        old_email = user.email
        changed = {name for name, value in serializer.validated_data.items() if getattr(user, name) != value}
        serializer.save()
        services.profile_updated(self.request, user, old_email=old_email, changed_fields=changed)

    def perform_destroy(self, instance):
        services.delete_own_account(self.request, instance)


@extend_schema(tags=["profile"], responses={200: TokenPairResponseSerializer})
class ChangePasswordView(generics.GenericAPIView):
    """Change your password. Every existing refresh token (all devices) is revoked;
    a fresh token pair is returned so the current client stays logged in."""

    serializer_class = ChangePasswordSerializer
    throttle_scope = "auth"  # stops guessing old_password with a stolen access token

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        services.set_password(
            request, request.user, serializer.validated_data["new_password"], action=Action.PASSWORD_CHANGED
        )
        update_session_auth_hash(request, request.user)
        refresh = tokens_for(request.user)
        return Response(
            {
                "detail": "Password updated. Other sessions have been logged out.",
                "refresh": str(refresh),
                "access": str(refresh.access_token),
            }
        )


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
        if services.verify_email(request, serializer.validated_data["uid"], serializer.validated_data["token"]) is None:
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
        services.resend_verification(request, serializer.validated_data["email"])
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
        services.request_password_reset(request, serializer.validated_data["email"])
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
        services.set_password(request, user, data["new_password"], action=Action.PASSWORD_RESET)
        return Response({"detail": "Password has been reset. You can now log in."})
