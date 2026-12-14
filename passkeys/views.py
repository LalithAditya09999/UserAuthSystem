"""Browser endpoints for passkeys. Plain Django views (not DRF) so the CSRF middleware protects them;
static/js/passkeys.js sends the CSRF token in the X-CSRFToken header."""

import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from accounts import login_flow
from accounts.security import ratelimit_view
from features.registry import feature_required

from . import services


def _json_body(request):
    try:
        return json.loads(request.body or b"{}")
    except ValueError:
        return {}


@feature_required("passkeys")
@login_required
def manage(request):
    return render(request, "passkeys/manage.html", {"passkeys": request.user.passkeys.all()})


@feature_required("passkeys")
@login_required
@require_POST
def register_options(request):
    return JsonResponse(services.registration_options(request.user))


@feature_required("passkeys")
@login_required
@require_POST
def register(request):
    body = _json_body(request)
    try:
        passkey = services.register(
            request, request.user, body.get("credential"), body.get("token", ""), body.get("name")
        )
    except services.PasskeyError as exc:
        return JsonResponse({"detail": str(exc)}, status=400)
    return JsonResponse({"detail": f"Passkey “{passkey.name}” added."}, status=201)


@feature_required("passkeys")
@login_required
@require_POST
def remove(request, passkey_id):
    if services.remove(request, request.user, passkey_id):
        messages.success(request, "Passkey removed.")
    return redirect("passkeys:manage")


@feature_required("passkeys")
@ratelimit_view("web-passkey", limit=30, period_seconds=10 * 60)
@require_POST
def login_options(request):
    return JsonResponse(services.authentication_options())


@feature_required("passkeys")
@ratelimit_view("web-passkey", limit=30, period_seconds=10 * 60)
@require_POST
def login(request):
    body = _json_body(request)
    try:
        user = services.authenticate(body.get("credential"), body.get("token", ""))
    except services.PasskeyError as exc:
        return JsonResponse({"detail": str(exc)}, status=400)
    response = login_flow.web_login(request, user, login_flow.PASSKEY, body.get("next"))
    return JsonResponse({"redirect": response.url})
