from drf_spectacular.utils import extend_schema, inline_serializer
from rest_framework import generics, permissions, serializers, status
from rest_framework.response import Response

from accounts import login_flow
from accounts.api_mixins import PublicAuthEndpoint
from accounts.serializers import DetailSerializer, TokenPairResponseSerializer
from features.registry import feature_permission

from . import services
from .models import Passkey

PASSKEYS = feature_permission("passkeys")

Options = inline_serializer("PasskeyOptions", {
    "options": serializers.DictField(help_text="Pass to navigator.credentials.create()/get() (base64url fields)."),
    "token": serializers.CharField(help_text="Send back with the credential. Valid 5 minutes, single use."),
})


class PasskeyCredentialSerializer(serializers.Serializer):
    credential = serializers.DictField(help_text="The PublicKeyCredential as JSON (base64url fields).")
    token = serializers.CharField()


class PasskeyRegisterSerializer(PasskeyCredentialSerializer):
    name = serializers.CharField(required=False, max_length=64)


class PasskeySerializer(serializers.ModelSerializer):
    class Meta:
        model = Passkey
        fields = ["id", "name", "backed_up", "created_at", "last_used_at"]


@extend_schema(tags=["passkeys"])
class PasskeyListView(generics.ListAPIView):
    serializer_class = PasskeySerializer
    permission_classes = [PASSKEYS, permissions.IsAuthenticated]
    pagination_class = None

    def get_queryset(self):
        return self.request.user.passkeys.all()


@extend_schema(tags=["passkeys"])
class PasskeyDeleteView(generics.DestroyAPIView):
    serializer_class = PasskeySerializer
    permission_classes = [PASSKEYS, permissions.IsAuthenticated]

    def get_queryset(self):
        return self.request.user.passkeys.all()

    def perform_destroy(self, instance):
        services.remove(self.request, self.request.user, instance.pk)


@extend_schema(tags=["passkeys"], request=None, responses={200: Options})
class RegisterOptionsView(generics.GenericAPIView):
    permission_classes = [PASSKEYS, permissions.IsAuthenticated]

    def post(self, request):
        return Response(services.registration_options(request.user))


@extend_schema(tags=["passkeys"], responses={201: PasskeySerializer, 400: DetailSerializer})
class RegisterView(generics.GenericAPIView):
    serializer_class = PasskeyRegisterSerializer
    permission_classes = [PASSKEYS, permissions.IsAuthenticated]

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        try:
            passkey = services.register(request, request.user, data["credential"], data["token"], data.get("name"))
        except services.PasskeyError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response(PasskeySerializer(passkey).data, status=status.HTTP_201_CREATED)


@extend_schema(tags=["passkeys"], request=None, responses={200: Options})
class LoginOptionsView(PublicAuthEndpoint, generics.GenericAPIView):
    permission_classes = [PASSKEYS]
    throttle_scope = "auth"

    def post(self, request):
        return Response(services.authentication_options())


@extend_schema(tags=["passkeys"], responses={200: TokenPairResponseSerializer, 400: DetailSerializer})
class LoginView(PublicAuthEndpoint, generics.GenericAPIView):
    """Sign in with a passkey. Counts as two factors, so no separate 2FA code is asked."""

    serializer_class = PasskeyCredentialSerializer
    permission_classes = [PASSKEYS]
    throttle_scope = "auth"

    def post(self, request):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            user = services.authenticate(serializer.validated_data["credential"], serializer.validated_data["token"])
        except services.PasskeyError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response({"detail": "Signed in.", **login_flow.api_login(request, user, login_flow.PASSKEY)})
