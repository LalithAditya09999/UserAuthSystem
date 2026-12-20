"""Request-level security helpers: trusted client IP and a cache-backed rate limiter."""

import functools
import hashlib
import ipaddress

from django.conf import settings
from django.core.cache import cache
from django.shortcuts import render

from tenants.context import current_pool_id


def client_ip(request):
    """The caller's IP, trusting X-Forwarded-For only for the configured number of proxies.

    Taking the left-most X-Forwarded-For value (as many apps do) lets an attacker
    send a fake header and get a fresh rate-limit bucket per request. Instead we
    count TRUSTED_PROXY_COUNT hops in from the right, which our own proxy appended.
    """
    remote_addr = request.META.get("REMOTE_ADDR", "")
    proxies = settings.TRUSTED_PROXY_COUNT
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    candidate = remote_addr
    if proxies and forwarded:
        hops = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
        if hops:
            candidate = hops[-min(proxies, len(hops))]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def is_rate_limited(scope, identity, limit, period_seconds):
    """Count a hit for (scope, identity); True once more than `limit` hits happen within the period.

    Uses the shared cache (database or Redis), so limits hold across workers and restarts.
    """
    # Per user pool: one app's traffic can't use up another pool's limits.
    digest = hashlib.sha256(f"{current_pool_id()}:{identity}".lower().encode()).hexdigest()
    key = f"ratelimit:{scope}:{digest}"
    cache.add(key, 0, timeout=period_seconds)
    try:
        count = cache.incr(key)
    except ValueError:  # expired between add() and incr()
        cache.set(key, 1, timeout=period_seconds)
        count = 1
    return count > limit


def ratelimit_view(scope, limit, period_seconds, methods=("POST",)):
    """Per-IP rate limit for HTML views; renders a 429 page when exceeded."""

    def decorator(view):
        @functools.wraps(view)
        def wrapper(request, *args, **kwargs):
            if request.method in methods and is_rate_limited(
                scope, client_ip(request) or "unknown", limit, period_seconds
            ):
                return render(request, "429.html", status=429)
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


def axes_username(request, credentials):
    """The username django-axes locks out, namespaced by user pool ("<pool id>:<username>")."""
    username = (credentials or {}).get("username")
    if username is None and request is not None:
        username = request.POST.get("username", "")
    return f"{current_pool_id()}:{username or ''}"
