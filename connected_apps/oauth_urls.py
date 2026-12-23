"""The standard endpoints. The namespace and names are the ones django-oauth-toolkit looks up;
its other views (implicit, device flow, self-registration, introspection…) are left out on purpose."""

from django.urls import path
from oauth2_provider.views import RevokeTokenView, TokenView, UserInfoView

from . import views

app_name = "oauth2_provider"

urlpatterns = [
    path("", views.discovery, name="root"),
    path("authorize/", views.AuthorizeView.as_view(), name="authorize"),
    path("token/", TokenView.as_view(), name="token"),
    path("userinfo/", UserInfoView.as_view(), name="user-info"),
    path("revoke/", RevokeTokenView.as_view(), name="revoke-token"),
    path("logout/", views.LogoutView.as_view(), name="rp-initiated-logout"),
    path(".well-known/openid-configuration", views.discovery, name="oidc-connect-discovery-info"),
    path(".well-known/oauth-authorization-server", views.discovery, name="oauth-server-metadata"),
    path(".well-known/jwks.json", views.jwks, name="jwks-info"),
]
