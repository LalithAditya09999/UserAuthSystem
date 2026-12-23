"""What happens around a connected app's sign-ins: consent, the pending request, revocation."""

import time
from urllib.parse import urlsplit

from django.db import transaction
from oauth2_provider.models import get_access_token_model, get_grant_model, get_id_token_model, get_refresh_token_model

from accounts.audit import Action, record

from .models import AppConsent

PENDING_KEY = "pending_app_sign_in"
PENDING_SECONDS = 15 * 60


# ---------------------------------------------------------------------------
# The sign-in an app is waiting for, kept in the session while the user logs in
# ---------------------------------------------------------------------------

def _origin(uri):
    parts = urlsplit(uri)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme in ("http", "https") else f"{parts.scheme}:"


def remember_pending(request, app, next_url, redirect_uri):
    """`redirect_uri` must already be validated against the app."""
    request.session[PENDING_KEY] = {
        "app": app.name,
        "next": next_url,
        "origin": _origin(redirect_uri),
        "expires": time.time() + PENDING_SECONDS,
    }


def pending(request):
    session = getattr(request, "session", None)
    data = session.get(PENDING_KEY) if session is not None else None
    return data if data and data["expires"] > time.time() else None


def clear_pending(request):
    request.session.pop(PENDING_KEY, None)


# ---------------------------------------------------------------------------
# Consent and revocation
# ---------------------------------------------------------------------------

def has_consented(user, app, scopes):
    consent = AppConsent.objects.filter(user=user, app=app).first()
    return consent is not None and set(scopes) <= set(consent.scopes)


def record_sign_in(request, app, allowed_scopes=()):
    consent, _ = AppConsent.objects.get_or_create(user=request.user, app=app)
    consent.scopes = sorted(set(consent.scopes) | set(allowed_scopes))
    consent.save()
    record(Action.APP_SIGN_IN, request=request, target=request.user, app=app.name)


def _delete_tokens(**filters):
    # Refresh tokens first: they point at the access tokens.
    for model in (get_refresh_token_model(), get_access_token_model(), get_id_token_model(), get_grant_model()):
        model.objects.filter(**filters).delete()


def revoke_user_tokens(user):
    """End the user's sign-ins to every connected app (password change, deactivation, deletion)."""
    _delete_tokens(user=user)


@transaction.atomic
def disconnect(request, user, app):
    """The user removes an app: it loses its tokens and must ask again next time."""
    _delete_tokens(user=user, application=app)
    AppConsent.objects.filter(user=user, app=app).delete()
    record(Action.APP_DISCONNECTED, request=request, target=user, app=app.name)
