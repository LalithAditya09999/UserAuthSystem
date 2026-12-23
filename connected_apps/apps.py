from django.apps import AppConfig


class ConnectedAppsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "connected_apps"
    verbose_name = "Connected apps (OAuth2 / OpenID Connect)"
