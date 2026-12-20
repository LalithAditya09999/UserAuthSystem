"""The tenant (app) the current request belongs to.

TenantMiddleware sets it for every request; the user managers (accounts.models) read it to
scope every query to that tenant's user pool. Outside a request (shell, migrations,
management commands) no tenant is set and queries are unscoped.
"""

import contextlib
import contextvars

from django.core.cache import cache

_current = contextvars.ContextVar("current_tenant", default=None)
PLATFORM_CACHE_KEY = "tenants:platform-id:v1"


def current_tenant():
    return _current.get()


def current_tenant_id():
    tenant = _current.get()
    return tenant.pk if tenant is not None else None


def current_pool_id():
    """The user pool queries are scoped to: the app's own, or the one it shares (single sign-on)."""
    tenant = _current.get()
    return tenant.pool_id if tenant is not None else None


@contextlib.contextmanager
def tenant_context(tenant):
    """Run code as if inside a request for `tenant` (None = unscoped)."""
    token = _current.set(tenant)
    try:
        yield tenant
    finally:
        _current.reset(token)


def platform_tenant():
    from .models import Tenant

    tenant_id = cache.get(PLATFORM_CACHE_KEY)
    tenant = Tenant.objects.filter(pk=tenant_id).first() if tenant_id else None
    if tenant is None:
        tenant = Tenant.objects.get(is_platform=True)
        cache.set(PLATFORM_CACHE_KEY, tenant.pk, 300)
    return tenant


def current_or_platform_tenant():
    return current_tenant() or platform_tenant()


def current_pool_tenant():
    """The tenant that owns the user pool of the current app (new users are created in it)."""
    return current_or_platform_tenant().pool
