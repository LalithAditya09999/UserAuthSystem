from django.core import signing
from drf_spectacular.utils import extend_schema, inline_serializer
from rest_framework import generics, permissions, serializers, status
from rest_framework.response import Response

from accounts import login_flow
from accounts.api_mixins import PublicAuthEndpoint
from accounts.serializers import DetailSerializer, TokenPairResponseSerializer
from features.registry import feature_permission

from . import services

SETUP_SALT = "mfa.api.setup"
SETUP_SECONDS = 10 * 60


class CodeSerializer(serializers.Serializer):
    code = serializers.CharField(max_length=12)


class ConfirmSerializer(CodeSerializer):
    setup_token = serializers.CharField()


class DisableSerializer(CodeSerializer):
    password = serializers.CharField(required=False, allow_blank=True)


class ChallengeSerializer(CodeSerializer):
    mfa_token = serializers.CharField()


BackupCodes = inline_serializer("BackupCodes", {"backup_codes": serializers.ListField(child=serializers.CharField())})
Status = inline_serializer("TwoFactorStatus", {
    "enabled": serializers.BooleanField(), "backup_codes_remaining": serializers.IntegerField(),
})
Setup = inline_serializer("TwoFactorSetup", {
    "secret": serializers.CharField(), "otpauth_uri": serializers.CharField(),
    "qr_svg": serializers.CharField(help_text="data: URI of a QR code to show in an <img>"),
    "setup_token": serializers.CharField(),
})

TOTP = feature_permission("totp")


@extend_schema(tags=["2FA"], responses={200: Status})
class StatusView(generics.GenericAPIView):
    permission_classes = [TOTP, permissions.IsAuthenticated]

    def get(self, request):
        return Response({
            "enabled": services.has_totp(request.user),
            "backup_codes_remaining": services.remaining_backup_codes(request.user),
        })


@extend_schema(tags=["2FA"], request=None, responses={200: Setup, 400: DetailSerializer})
class SetupView(generics.GenericAPIView):
    """Start 2FA setup: show the QR / secret, then POST a code to /confirm/ with the setup_token."""

    permission_classes = [TOTP, permissions.IsAuthenticated]

    def post(self, request):
        if services.has_totp(request.user):
            return Response({"detail": "2FA is already on."}, status=status.HTTP_400_BAD_REQUEST)
        secret = services.new_secret()
        uri = services.provisioning_uri(request.user, secret)
        token = signing.dumps({"user": str(request.user.pk), "secret": secret}, salt=SETUP_SALT)
        return Response(
            {"secret": secret, "otpauth_uri": uri, "qr_svg": services.qr_data_uri(uri), "setup_token": token}
        )


@extend_schema(tags=["2FA"], responses={200: BackupCodes, 400: DetailSerializer})
class ConfirmView(generics.GenericAPIView):
    """Finish setup with a code from the app. Returns backup codes — shown only this once."""

    serializer_class = ConfirmSerializer
    permission_classes = [TOTP, permissions.IsAuthenticated]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            data = signing.loads(serializer.validated_data["setup_token"], salt=SETUP_SALT, max_age=SETUP_SECONDS)
        except signing.BadSignature:
            return Response({"detail": "Setup expired; start again."}, status=status.HTTP_400_BAD_REQUEST)
        if data["user"] != str(request.user.pk):
            return Response({"detail": "Setup token is not yours."}, status=status.HTTP_400_BAD_REQUEST)
        codes = services.confirm_setup(request, request.user, data["secret"], serializer.validated_data["code"])
        if codes is None:
            return Response({"detail": "Invalid code."}, status=status.HTTP_400_BAD_REQUEST)
        return Response({"backup_codes": codes})


@extend_schema(tags=["2FA"], responses={200: DetailSerializer, 400: DetailSerializer})
class DisableView(generics.GenericAPIView):
    """Turn 2FA off. Needs a current code and (if the account has one) the password."""

    serializer_class = DisableSerializer
    permission_classes = [TOTP, permissions.IsAuthenticated]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = request.user
        if user.has_usable_password() and not user.check_password(serializer.validated_data.get("password", "")):
            return Response({"detail": "Wrong password."}, status=status.HTTP_400_BAD_REQUEST)
        if not services.verify(request, user, serializer.validated_data["code"]):
            return Response({"detail": "Invalid code."}, status=status.HTTP_400_BAD_REQUEST)
        services.disable(request, user)
        return Response({"detail": "Two-factor authentication is off."})


@extend_schema(tags=["2FA"], responses={200: BackupCodes, 400: DetailSerializer})
class RegenerateView(generics.GenericAPIView):
    """Replace all backup codes (the old ones stop working)."""

    serializer_class = CodeSerializer
    permission_classes = [TOTP, permissions.IsAuthenticated]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if not services.verify(request, request.user, serializer.validated_data["code"]):
            return Response({"detail": "Invalid code."}, status=status.HTTP_400_BAD_REQUEST)
        return Response({"backup_codes": services.regenerate_backup_codes(request, request.user)})


@extend_schema(tags=["2FA"], responses={200: TokenPairResponseSerializer, 400: DetailSerializer})
class ChallengeView(PublicAuthEndpoint, generics.GenericAPIView):
    """Second step of login: `mfa_token` from the login response + the authenticator (or backup) code."""

    serializer_class = ChallengeSerializer
    permission_classes = [permissions.AllowAny]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            tokens = login_flow.complete_api_challenge(
                request, serializer.validated_data["mfa_token"], serializer.validated_data["code"]
            )
        except login_flow.ChallengeFailed as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response({"detail": "Signed in.", **tokens})
