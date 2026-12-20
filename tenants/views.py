from django.contrib.auth import logout
from django.shortcuts import get_object_or_404, redirect

from accounts.login_flow import safe_next_url

from .middleware import SESSION_KEY
from .models import Tenant


def enter(request, slug):
    """Hosted-login link for an app: /t/clinician/ -> that app's login page.

    Switching to an app with a different user pool ends the current session, so a session
    can never hold a user of one pool while serving another. Apps sharing a pool keep the
    session: that's single sign-on.
    """
    tenant = get_object_or_404(Tenant, slug=slug, is_active=True)
    if request.session.get(SESSION_KEY) != tenant.slug:
        if getattr(request, "tenant", None) is None or request.tenant.pool_id != tenant.pool_id:
            logout(request)
        request.session[SESSION_KEY] = tenant.slug
    return redirect(safe_next_url(request, request.GET.get("next")) if request.GET.get("next") else "login")
