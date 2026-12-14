from django.conf import settings
from django.http import Http404
from drf_spectacular.utils import extend_schema
from rest_framework import generics, serializers, status
from rest_framework.response import Response

from accounts import login_flow
from accounts.api_mixins import PublicAuthEndpoint
from accounts.serializers import DetailSerializer, LoginResponseSerializer
from features.registry import feature_permission

from . import google, services


class GoogleTokenSerializer(serializers.Serializer):
    id_token = serializers.CharField(help_text="The ID token from Google Identity Services on your client.")


@extend_schema(tags=["social sign-in"], responses={200: LoginResponseSerializer, 400: DetailSerializer})
class GoogleLoginView(PublicAuthEndpoint, generics.GenericAPIView):
    """Sign in with a Google ID token obtained by a mobile/SPA client. Returns tokens or a 2FA challenge."""

    serializer_class = GoogleTokenSerializer
    permission_classes = [feature_permission("google")]
    throttle_scope = "auth"

    def post(self, request):
        if not settings.GOOGLE_CLIENT_ID:
            raise Http404("Google sign-in is not configured")
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            claims = google.verify_id_token(serializer.validated_data["id_token"])
            user = services.user_for_google(request, claims)
        except (google.GoogleError, services.SocialLoginError) as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response(login_flow.api_login(request, user, login_flow.GOOGLE))
