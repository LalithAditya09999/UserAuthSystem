from csp.decorators import csp_update
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView, SpectacularSwaggerSplitView

from .views import healthz

# Swagger UI / ReDoc set inline styles from their own JS. Allow inline *styles* (never scripts)
# on these two read-only pages only.
docs_csp = csp_update({"style-src": ["'unsafe-inline'"]})

urlpatterns = [
    path("healthz/", healthz, name="healthz"),
    path("admin/", admin.site.urls),
    # API docs (split view = no inline script, so it works under our Content Security Policy)
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/", docs_csp(SpectacularSwaggerSplitView.as_view(url_name="schema")), name="swagger-ui"),
    path("api/redoc/", docs_csp(SpectacularRedocView.as_view(url_name="schema")), name="redoc"),
    # REST API
    path("api/auth/", include("accounts.api_urls")),
    path("api/users/", include("users.api_urls")),
    # HTML pages
    path("", include("accounts.urls")),
    path("manage/", include("users.urls")),
]
