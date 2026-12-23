import json

from jwcrypto.jws import JWS
from oauth2_provider.oauth2_validators import OAuth2Validator

from .keys import verification_jwk


def may_use_app(user, app):
    """Checked on every token use, not just at login: an active user, from the app's own user pool."""
    return bool(
        user is not None
        and app is not None
        and user.is_active
        and user.deleted is None
        and user.tenant_id == app.tenant.pool_id
    )


class TenantOAuth2Validator(OAuth2Validator):
    """django-oauth-toolkit's rules, narrowed to what this service offers."""

    # Which scope releases which claim. `None` as a scope never matches, so nothing leaks by default.
    oidc_claim_scope = {
        "sub": "openid",
        "tid": "openid",
        "name": "profile",
        "given_name": "profile",
        "family_name": "profile",
        "preferred_username": "profile",
        "updated_at": "profile",
        "email": "email",
        "email_verified": "email",
        "phone_number": "phone",
    }

    def get_additional_claims(self):
        return {
            "tid": lambda r: str(r.user.tenant_id),
            "name": lambda r: r.user.get_full_name() or r.user.username,
            "given_name": lambda r: r.user.first_name,
            "family_name": lambda r: r.user.last_name,
            "preferred_username": lambda r: r.user.username,
            "updated_at": lambda r: int(r.user.last_updated.timestamp()),
            "email": lambda r: r.user.email,
            "email_verified": lambda r: r.user.email_verified,
            "phone_number": lambda r: r.user.phone_number,
        }

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        return grant_type in ("authorization_code", "refresh_token") and super().validate_grant_type(
            client_id, grant_type, client, request, *args, **kwargs
        )

    def validate_response_type(self, client_id, response_type, client, request, *args, **kwargs):
        return response_type == "code"

    # prompt=none: the library leaves these unimplemented (it would crash). AuthorizeView answers
    # login_required / consent_required itself.
    def validate_silent_login(self, request):
        return True

    def validate_silent_authorization(self, request):
        return True

    def validate_user(self, *args, **kwargs):
        return False  # no password grant: apps never see passwords

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        return super().validate_code(client_id, code, client, request, *args, **kwargs) and may_use_app(
            request.user, client
        )

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        return super().validate_refresh_token(refresh_token, client, request, *args, **kwargs) and may_use_app(
            request.user, client
        )

    def validate_bearer_token(self, token, scopes, request):
        return super().validate_bearer_token(token, scopes, request) and may_use_app(request.user, request.client)

    def validate_id_token(self, token, scopes, request):
        return False  # an ID token says who signed in; it is not a key to call us with

    def _get_key_for_token(self, token):
        """Verify logout hints with the key named in the token, so they survive key rotation."""
        unverified = JWS()
        unverified.deserialize(token)
        return verification_jwk(json.loads(unverified.objects["protected"]).get("kid", ""))
