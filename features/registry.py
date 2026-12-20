"""Reading the feature switchboard: `is_enabled("magic_login")`, view guards and a DRF permission."""

import functools

from django.core.cache import cache
from django.http import Http404
from rest_framework.permissions import BasePermission

from tenants.context import current_or_platform_tenant

from .models import SiteFeatures

CACHE_SECONDS = 30

FEATURE_NAMES = [
    "password_login", "magic_login", "passkeys", "google",
    "registration", "email_verification", "totp", "totp_required_for_staff",
]


def _cache_key(tenant):
    return f"features:v2:{tenant.pk}"


def for_tenant(tenant):
    """The SiteFeatures row of a tenant, created with defaults on first use."""
    row, _ = SiteFeatures.objects.get_or_create(tenant=tenant)
    return row


def current():
    """The current app's feature flags as a dict. Cached briefly; saving the settings clears the cache."""
    tenant = current_or_platform_tenant()
    flags = cache.get(_cache_key(tenant))
    if flags is None:
        row = for_tenant(tenant)
        flags = {name: getattr(row, name) for name in FEATURE_NAMES}
        cache.set(_cache_key(tenant), flags, CACHE_SECONDS)
    return flags


def is_enabled(name):
    if name not in FEATURE_NAMES:
        raise KeyError(f"Unknown feature: {name}")
    return current()[name]


def clear_cache(tenant=None):
    cache.delete(_cache_key(tenant or current_or_platform_tenant()))


def feature_required(name):
    """Django view decorator: a switched-off feature looks like it doesn't exist (404)."""

    def decorator(view):
        @functools.wraps(view)
        def wrapper(request, *args, **kwargs):
            if not is_enabled(name):
                raise Http404(f"{name} is not enabled")
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


def feature_permission(name):
    """DRF permission class for one feature: `permission_classes = [feature_permission("totp"), ...]`."""

    class RequiresFeature(BasePermission):
        def has_permission(self, request, view):
            if not is_enabled(name):
                raise Http404(f"{name} is not enabled")
            return True

    RequiresFeature.__name__ = f"Requires_{name}"
    return RequiresFeature
