from django.urls import path

from . import views

app_name = "social"

urlpatterns = [
    path("google/", views.start, name="google_start"),
    path("google/callback/", views.callback, name="google_callback"),
]
