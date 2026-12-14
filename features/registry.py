"""Reading the feature switchboard: `is_enabled("magic_login")`, view guards and a DRF permission."""

import functools

from django.core.cache import cache
from django.http import Http404
from rest_framework.permissions import BasePermission

from .models import SiteFeatures

CACHE_KEY = "site-features:v1"
CACHE_SECONDS = 30

FEATURE_NAMES = [
    "password_login", "magic_login", "passkeys", "google",
    "registration", "email_verification", "totp", "totp_required_for_staff",
]


def current():
    """All feature flags as a dict. Cached briefly; saving the settings clears the cache."""
    flags = cache.get(CACHE_KEY)
    if flags is None:
        row, _ = SiteFeatures.objects.get_or_create(pk=1)
        flags = {name: getattr(row, name) for name in FEATURE_NAMES}
        cache.set(CACHE_KEY, flags, CACHE_SECONDS)
    return flags


def is_enabled(name):
    if name not in FEATURE_NAMES:
        raise KeyError(f"Unknown feature: {name}")
    return current()[name]


def clear_cache():
    cache.delete(CACHE_KEY)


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
