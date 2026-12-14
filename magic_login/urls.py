from django.urls import path

from . import views

app_name = "magic_login"

urlpatterns = [
    path("", views.request_link, name="request"),
    path("code/", views.verify_code, name="verify_code"),
    path("<str:token>/", views.confirm_link, name="confirm"),
]
