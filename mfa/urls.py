from django.urls import path

from . import views

app_name = "mfa"

urlpatterns = [
    path("", views.manage, name="manage"),
    path("backup-codes/", views.regenerate, name="regenerate"),
    path("disable/", views.disable, name="disable"),
]
