"""Links in emails must land in the right app even in a fresh browser (no header, no session)."""

from urllib.parse import quote

from django.conf import settings
from django.urls import reverse


def _identified_by_host(request):
    base = settings.TENANT_BASE_DOMAIN
    return bool(base) and request.get_host().split(":")[0].lower().endswith("." + base)


def entry_prefix(request):
    """'/t/<slug>/' when the app must be named in the link; '' for the platform or a tenant subdomain."""
    tenant = getattr(request, "tenant", None)
    if tenant is None or tenant.is_platform or _identified_by_host(request):
        return ""
    return reverse("enter_tenant", args=[tenant.slug])


def absolute_link(request, path):
    """Absolute URL for `path` that first selects the request's app (via /t/<slug>/?next=...)."""
    prefix = entry_prefix(request)
    url = f"{prefix}?next={quote(path, safe='/')}" if prefix else path
    return request.build_absolute_uri(url)
