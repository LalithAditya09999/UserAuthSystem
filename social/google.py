"""Google OpenID Connect: build the sign-in URL, exchange the code, verify the ID token."""

import base64
import hashlib
import secrets
from functools import lru_cache
from urllib.parse import urlencode

import jwt
import requests
from django.conf import settings

AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
ISSUERS = ("https://accounts.google.com", "accounts.google.com")
TIMEOUT_SECONDS = 10


class GoogleError(Exception):
    pass


def new_flow_state():
    """Random values bound to this browser session: state (CSRF), nonce (replay), PKCE verifier."""
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
            "verifier": verifier, "challenge": challenge}


def authorization_url(redirect_uri, flow):
    params = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": flow["state"],
        "nonce": flow["nonce"],
        "code_challenge": flow["challenge"],
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    return f"{AUTHORIZE_URL}?{urlencode(params)}"


def exchange_code(code, redirect_uri, verifier):
    """Server-to-server: authorization code -> ID token."""
    try:
        response = requests.post(TOKEN_URL, data={
            "code": code,
            "client_id": settings.GOOGLE_CLIENT_ID,
            "client_secret": settings.GOOGLE_CLIENT_SECRET,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
            "code_verifier": verifier,
        }, timeout=TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        raise GoogleError("Couldn't reach Google. Please try again.") from exc
    if response.status_code != 200 or "id_token" not in response.json():
        raise GoogleError("Google sign-in failed. Please try again.")
    return response.json()["id_token"]


@lru_cache(maxsize=1)
def _jwks_client():
    return jwt.PyJWKClient(JWKS_URL, cache_keys=True, lifespan=3600, timeout=TIMEOUT_SECONDS)


def verify_id_token(id_token, nonce=None):
    """Check signature (Google's published keys), audience, issuer, expiry and nonce. Returns the claims."""
    try:
        signing_key = _jwks_client().get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=settings.GOOGLE_CLIENT_ID,
            options={"require": ["exp", "iat", "iss", "sub", "aud"]},
        )
    except jwt.PyJWTError as exc:
        raise GoogleError("Google sign-in couldn't be verified.") from exc
    if claims.get("iss") not in ISSUERS:
        raise GoogleError("Google sign-in couldn't be verified.")
    if nonce is not None and not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise GoogleError("Google sign-in couldn't be verified.")
    return claims
