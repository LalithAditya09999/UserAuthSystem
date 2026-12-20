from django.apps import AppConfig


class AccountsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "accounts"

    def ready(self):
        from rest_framework_simplejwt import state
        from rest_framework_simplejwt.settings import api_settings

        from . import schema, signals  # noqa: F401 - registers the API-docs auth scheme and audit receivers
        from .jwt_keys import KeyIdTokenBackend

        # SimpleJWT keeps one module-level token backend; use ours so tokens carry a `kid` header.
        state.token_backend = KeyIdTokenBackend(
            api_settings.ALGORITHM, api_settings.SIGNING_KEY, api_settings.VERIFYING_KEY, api_settings.AUDIENCE,
            api_settings.ISSUER, api_settings.JWK_URL, api_settings.LEEWAY, api_settings.JSON_ENCODER,
        )
