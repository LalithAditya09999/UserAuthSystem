from django.conf import settings
from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect
from django.urls import reverse

from accounts import login_flow
from accounts.security import ratelimit_view
from features.registry import feature_required

from . import google, services

SESSION_KEY = "google_oauth"


def _configured(view):
    def wrapper(request, *args, **kwargs):
        if not settings.GOOGLE_CLIENT_ID:
            raise Http404("Google sign-in is not configured")
        return view(request, *args, **kwargs)

    return wrapper


@feature_required("google")
@_configured
@ratelimit_view("web-google", limit=30, period_seconds=10 * 60, methods=("GET",))
def start(request):
    flow = google.new_flow_state()
    flow["next"] = login_flow.safe_next_url(request, request.GET.get("next"))
    request.session[SESSION_KEY] = flow
    return redirect(google.authorization_url(request.build_absolute_uri(reverse("social:google_callback")), flow))


@feature_required("google")
@_configured
def callback(request):
    flow = request.session.pop(SESSION_KEY, None)
    if not flow or request.GET.get("state") != flow["state"] or "code" not in request.GET:
        messages.error(request, "Google sign-in was cancelled or expired. Please try again.")
        return redirect("login")
    try:
        id_token = google.exchange_code(
            request.GET["code"], request.build_absolute_uri(reverse("social:google_callback")), flow["verifier"]
        )
        claims = google.verify_id_token(id_token, nonce=flow["nonce"])
        user = services.user_for_google(request, claims)
    except (google.GoogleError, services.SocialLoginError) as exc:
        messages.error(request, str(exc))
        return redirect("login")
    return login_flow.web_login(request, user, login_flow.GOOGLE, flow["next"])
