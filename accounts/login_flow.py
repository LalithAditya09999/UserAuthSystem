"""The single finish line for every sign-in method.

Password, email link/code, Google and passkey views prove *who* the user is, then hand over to
`web_login` / `api_login`. This module decides whether a second factor is still needed and
then logs the user in (session) or issues JWTs — so no login method can skip 2FA, auditing,
the axes failure reset or last_login.
"""

import secrets
import time

from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.contrib.auth.signals import user_logged_in
from django.core import signing
from django.core.cache import cache
from django.shortcuts import redirect, resolve_url
from django.utils.http import url_has_allowed_host_and_scheme

from connected_apps.services import pending as pending_app_sign_in
from features.registry import is_enabled
from mfa import services as mfa

from .jwt_keys import tokens_for

User = get_user_model()

PASSWORD = "password"
EMAIL_LINK = "email_link"
EMAIL_CODE = "email_code"
GOOGLE = "google"
PASSKEY = "passkey"

SESSION_KEY = "pending_login"
AUTH_TIME_KEY = "auth_time"  # when this session logged in, for apps that ask for a recent login
MFA_TOKEN_SALT = "accounts.login_flow.mfa"
CHALLENGE_SECONDS = 5 * 60
MAX_CHALLENGE_ATTEMPTS = 5


class ChallengeFailed(Exception):
    """The 2FA step can't continue (expired, too many attempts, already used); start the login again."""


def needs_second_factor(user, method):
    # A passkey already combines possession of a device with a biometric/PIN: two factors.
    return method != PASSKEY and is_enabled("totp") and mfa.has_totp(user)


# ---------------------------------------------------------------------------
# Web (session)
# ---------------------------------------------------------------------------

def safe_next_url(request, next_url):
    """Only redirect within this site (prevents open redirects via ?next=https://evil.example)."""
    if next_url and url_has_allowed_host_and_scheme(
        next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return next_url
    # No explicit target (email code, Google…): go back to the app waiting for this sign-in, if any.
    waiting = pending_app_sign_in(request)
    return waiting["next"] if waiting else resolve_url(settings.LOGIN_REDIRECT_URL)


def web_login(request, user, method, next_url=None):
    """Log in, or park the user at the 2FA prompt. Returns the redirect response."""
    next_url = safe_next_url(request, next_url)
    if needs_second_factor(user, method):
        request.session[SESSION_KEY] = {
            "user": str(user.pk),
            "method": method,
            "next": next_url,
            "expires": time.time() + CHALLENGE_SECONDS,
            "attempts": 0,
        }
        return redirect("mfa_challenge")
    _session_login(request, user, method, used_mfa=False)
    return redirect(next_url)


def pending_web_login(request):
    """(user, data) for the login waiting at the 2FA prompt, or None."""
    data = request.session.get(SESSION_KEY)
    if not data or data["expires"] < time.time():
        request.session.pop(SESSION_KEY, None)
        return None
    user = User.objects.filter(pk=data["user"], is_active=True).first()
    return (user, data) if user else None


def complete_web_challenge(request, code):
    """Check the 2FA code. Returns the redirect on success, None on a wrong code.

    Raises ChallengeFailed once the attempts are used up (the user must log in again).
    """
    pending = pending_web_login(request)
    if pending is None:
        raise ChallengeFailed("Your sign-in expired. Please log in again.")
    user, data = pending
    if not mfa.verify(request, user, code):
        data["attempts"] += 1
        if data["attempts"] >= MAX_CHALLENGE_ATTEMPTS:
            request.session.pop(SESSION_KEY, None)
            raise ChallengeFailed("Too many wrong codes. Please log in again.")
        request.session[SESSION_KEY] = data
        return None
    request.session.pop(SESSION_KEY, None)
    _session_login(request, user, data["method"], used_mfa=True)
    return redirect(data["next"])


def _session_login(request, user, method, used_mfa):
    request.login_method = method
    request.login_mfa = used_mfa
    # Sends user_logged_in: audit entry, last_login, axes failure reset.
    login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    request.session[AUTH_TIME_KEY] = int(time.time())


# ---------------------------------------------------------------------------
# API (JWT)
# ---------------------------------------------------------------------------

def api_login(request, user, method):
    """Response body for a successful first factor: tokens, or a 2FA challenge."""
    if needs_second_factor(user, method):
        token = signing.dumps(
            {"user": str(user.pk), "method": method, "nonce": secrets.token_hex(16)}, salt=MFA_TOKEN_SALT
        )
        return {
            "mfa_required": True,
            "mfa_token": token,
            "detail": "Enter the code from your authenticator app (or a backup code).",
        }
    return issue_tokens(request, user, method, used_mfa=False)


def complete_api_challenge(request, mfa_token, code):
    """Token pair for a valid (mfa_token, code). Raises ChallengeFailed otherwise."""
    try:
        data = signing.loads(mfa_token, salt=MFA_TOKEN_SALT, max_age=CHALLENGE_SECONDS)
    except signing.BadSignature as exc:  # includes SignatureExpired
        raise ChallengeFailed("This sign-in has expired. Please log in again.") from exc

    used_key = f"mfa-token-used:{data['nonce']}"
    attempts_key = f"mfa-token-attempts:{data['nonce']}"
    if cache.get(used_key):
        raise ChallengeFailed("This sign-in was already completed. Please log in again.")
    cache.add(attempts_key, 0, CHALLENGE_SECONDS)
    if cache.incr(attempts_key) > MAX_CHALLENGE_ATTEMPTS:
        raise ChallengeFailed("Too many wrong codes. Please log in again.")

    user = User.objects.filter(pk=data["user"], is_active=True).first()
    if user is None or not mfa.verify(request, user, code):
        raise ChallengeFailed("Invalid code.")
    cache.set(used_key, True, CHALLENGE_SECONDS)
    return issue_tokens(request, user, data["method"], used_mfa=True)


def issue_tokens(request, user, method, used_mfa):
    request.login_method = method
    request.login_mfa = used_mfa
    refresh = tokens_for(user)
    # SimpleJWT doesn't send Django's login signal; sending it resets the axes failure count,
    # updates last_login and writes the audit entry, exactly like a web login.
    user_logged_in.send(sender=user.__class__, request=request, user=user)
    return {"refresh": str(refresh), "access": str(refresh.access_token)}
