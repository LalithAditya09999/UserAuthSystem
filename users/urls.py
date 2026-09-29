from django.urls import path

from . import views

app_name = "users"

urlpatterns = [
    path("", views.manage, name="manage"),
    path("<uuid:id>/edit/", views.edit_user, name="edit"),
    path("<uuid:id>/delete/", views.delete_user, name="delete"),
    path("<uuid:id>/restore/", views.restore_user, name="restore"),
]
