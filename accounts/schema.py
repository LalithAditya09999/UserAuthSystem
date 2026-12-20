from drf_spectacular.contrib.rest_framework_simplejwt import SimpleJWTScheme


class TenantJWTScheme(SimpleJWTScheme):
    """Documents TenantJWTAuthentication as the usual Bearer JWT in the OpenAPI schema."""

    target_class = "accounts.jwt_keys.TenantJWTAuthentication"
    name = "jwtAuth"
