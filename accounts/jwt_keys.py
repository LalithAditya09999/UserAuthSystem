"""Asymmetric JWTs (EdDSA / Ed25519) that connected apps can verify themselves.

The private key never leaves this service. Apps fetch the public key from
/.well-known/jwks.json and check `iss`, `exp` and `tid` (the app/tenant the user belongs to).
"""

import json

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.cache import cache_control
from jwt.algorithms import OKPAlgorithm
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.backends import TokenBackend
from rest_framework_simplejwt.exceptions import AuthenticationFailed
from rest_framework_simplejwt.tokens import RefreshToken

from tenants.context import current_tenant

TENANT_CLAIM = "tid"


def jwks():
    public_key = load_pem_public_key(settings.SIMPLE_JWT["VERIFYING_KEY"].encode())
    jwk = json.loads(OKPAlgorithm.to_jwk(public_key))
    jwk.update({"kid": settings.JWT_KEY_ID, "alg": "EdDSA", "use": "sig"})
    return {"keys": [jwk]}


@cache_control(public=True, max_age=3600)
def jwks_view(request):
    return JsonResponse(jwks())


class KeyIdTokenBackend(TokenBackend):
    """SimpleJWT's backend plus a key-id (`kid`) header, so apps pick the right key from the
    JWKS and keys can be rotated later without breaking verification."""

    def encode(self, payload):
        jwt_payload = payload.copy()
        if self.audience is not None:
            jwt_payload["aud"] = self.audience
        if self.issuer is not None:
            jwt_payload["iss"] = self.issuer
        return jwt.encode(
            jwt_payload,
            self.prepared_signing_key,
            algorithm=self.algorithm,
            json_encoder=self.json_encoder,
            headers={"kid": settings.JWT_KEY_ID},
        )


def tokens_for(user):
    """A refresh/access pair carrying the user's pool (`tid`) and the app it was issued in (`app`)."""
    refresh = RefreshToken.for_user(user)
    refresh[TENANT_CLAIM] = str(user.tenant_id)
    tenant = current_tenant()
    if tenant is not None:
        refresh["app"] = tenant.slug
    return refresh


class TenantJWTAuthentication(JWTAuthentication):
    """Rejects a token issued for one app (tenant) when presented to another.

    The tenant-scoped user lookup already fails in that case; this makes the rule explicit.
    """

    def authenticate(self, request):
        result = super().authenticate(request)
        if result is None:
            return None
        user, token = result
        tenant = getattr(request, "tenant", None)
        # `tid` is the user pool: a token works in every app sharing that pool (single sign-on).
        if tenant is None or token.get(TENANT_CLAIM) != str(tenant.pool_id):
            raise AuthenticationFailed("Token was issued for a different app.", code="wrong_tenant")
        return user, token
