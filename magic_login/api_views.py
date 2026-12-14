from drf_spectacular.utils import extend_schema
from rest_framework import generics, serializers, status
from rest_framework.response import Response

from accounts import login_flow
from accounts.api_mixins import PublicAuthEndpoint
from accounts.serializers import DetailSerializer, EmailSerializer, LoginResponseSerializer
from features.registry import feature_permission

from . import services


class VerifySerializer(serializers.Serializer):
    email = serializers.EmailField(required=False)
    code = serializers.CharField(required=False, max_length=6)
    token = serializers.CharField(required=False, help_text="The token from the emailed link, instead of email+code.")

    def validate(self, attrs):
        if not attrs.get("token") and not (attrs.get("email") and attrs.get("code")):
            raise serializers.ValidationError("Send either `token`, or `email` and `code`.")
        return attrs


@extend_schema(tags=["email sign-in"], responses={200: DetailSerializer})
class RequestView(PublicAuthEndpoint, generics.GenericAPIView):
    """Email a one-time sign-in link and 6-digit code. Always 200 (no account enumeration)."""

    serializer_class = EmailSerializer
    permission_classes = [feature_permission("magic_login")]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        services.request_sign_in(request, serializer.validated_data["email"])
        return Response({"detail": "If an account matches that email, a sign-in code has been sent to it."})


@extend_schema(tags=["email sign-in"], responses={200: LoginResponseSerializer, 400: DetailSerializer})
class VerifyView(PublicAuthEndpoint, generics.GenericAPIView):
    """Exchange the emailed code (or link token) for tokens — or a 2FA challenge."""

    serializer_class = VerifySerializer
    permission_classes = [feature_permission("magic_login")]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        if data.get("token"):
            user, method = services.redeem_link(data["token"]), login_flow.EMAIL_LINK
        else:
            user, method = services.redeem_code(data["email"], data["code"]), login_flow.EMAIL_CODE
        if user is None:
            return Response({"detail": "Invalid or expired code."}, status=status.HTTP_400_BAD_REQUEST)
        return Response(login_flow.api_login(request, user, method))
