from csp.decorators import csp_update
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView, SpectacularSwaggerSplitView

from accounts.jwt_keys import jwks_view
from features.views import feature_list, manage_features
from mfa.views import challenge as mfa_challenge
from social.api_views import GoogleLoginView
from tenants.views import enter as enter_tenant

from .views import healthz

# Swagger UI / ReDoc set inline styles from their own JS. Allow inline *styles* (never scripts)
# on these two read-only pages only.
docs_csp = csp_update({"style-src": ["'unsafe-inline'"]})

urlpatterns = [
    path("healthz/", healthz, name="healthz"),
    path(".well-known/jwks.json", jwks_view, name="jwks"),
    path("t/<slug:slug>/", enter_tenant, name="enter_tenant"),
    # "Sign in with…" for connected apps (OAuth2 / OpenID Connect)
    path("oauth/", include("connected_apps.oauth_urls")),
    path("admin/", admin.site.urls),
    # API docs (split view = no inline script, so it works under our Content Security Policy)
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/", docs_csp(SpectacularSwaggerSplitView.as_view(url_name="schema")), name="swagger-ui"),
    path("api/redoc/", docs_csp(SpectacularRedocView.as_view(url_name="schema")), name="redoc"),
    # REST API
    path("api/auth/", include("accounts.api_urls")),
    path("api/auth/features/", feature_list, name="api-features"),
    path("api/auth/email-login/", include("magic_login.api_urls")),
    path("api/auth/2fa/", include("mfa.api_urls")),
    path("api/auth/google/", GoogleLoginView.as_view(), name="api-google-login"),
    path("api/auth/passkeys/", include("passkeys.api_urls")),
    path("api/users/", include("users.api_urls")),
    # HTML pages
    path("", include("accounts.urls")),
    path("login/email/", include("magic_login.urls")),
    path("login/2fa/", mfa_challenge, name="mfa_challenge"),
    path("login/", include("social.urls")),
    path("account/2fa/", include("mfa.urls")),
    path("account/passkeys/", include("passkeys.urls")),
    path("manage/apps/", include("connected_apps.urls")),
    path("manage/features/", manage_features, name="manage_features"),
    path("manage/", include("users.urls")),
]
