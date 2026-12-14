from django.urls import path

from . import views

app_name = "passkeys"

urlpatterns = [
    path("", views.manage, name="manage"),
    path("register/options/", views.register_options, name="register_options"),
    path("register/", views.register, name="register"),
    path("<uuid:passkey_id>/remove/", views.remove, name="remove"),
    path("login/options/", views.login_options, name="login_options"),
    path("login/", views.login, name="login"),
]
