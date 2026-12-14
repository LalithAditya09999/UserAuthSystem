from django.urls import path

from . import api_views

urlpatterns = [
    path("", api_views.StatusView.as_view(), name="api-2fa-status"),
    path("setup/", api_views.SetupView.as_view(), name="api-2fa-setup"),
    path("confirm/", api_views.ConfirmView.as_view(), name="api-2fa-confirm"),
    path("disable/", api_views.DisableView.as_view(), name="api-2fa-disable"),
    path("backup-codes/", api_views.RegenerateView.as_view(), name="api-2fa-backup-codes"),
    path("verify/", api_views.ChallengeView.as_view(), name="api-2fa-verify"),
]
