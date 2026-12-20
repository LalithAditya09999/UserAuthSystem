from django.conf import settings
from django.shortcuts import render

from .context import _current, platform_tenant
from .models import Tenant

SESSION_KEY = "tenant_slug"
HEADER = "HTTP_X_TENANT"


def resolve_slug(request):
    """Which app this request is for, in order of precedence:

    1. subdomain of TENANT_BASE_DOMAIN   clinician.auth.example.com
    2. X-Tenant header                   API clients / SPAs
    3. the session                       set by the hosted-login link /t/<slug>/
    4. none -> the platform tenant
    """
    base = settings.TENANT_BASE_DOMAIN
    host = request.get_host().split(":")[0].lower()
    if base and host.endswith("." + base):
        label = host[: -len(base) - 1]
        if label and "." not in label:
            return label
    header = request.META.get(HEADER, "").strip().lower()
    if header:
        return header
    if hasattr(request, "session"):
        return request.session.get(SESSION_KEY)
    return None


class TenantMiddleware:
    """Sets request.tenant and the tenant context for the rest of the request.

    Must run after SessionMiddleware and before AuthenticationMiddleware, so that the
    logged-in user is looked up inside the right tenant.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        slug = resolve_slug(request)
        if slug:
            tenant = Tenant.objects.filter(slug=slug, is_active=True).first()
            if tenant is None:
                return render(request, "tenants/unknown.html", {"slug": slug}, status=404)
        else:
            tenant = platform_tenant()
        request.tenant = tenant
        token = _current.set(tenant)
        try:
            return self.get_response(request)
        finally:
            _current.reset(token)
