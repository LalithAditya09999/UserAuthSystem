from django.urls import path

from . import views

app_name = "connected_apps"

urlpatterns = [
    path("", views.manage_apps, name="manage"),
    path("add/", views.add_app, name="add"),
    path("<int:pk>/", views.edit_app, name="edit"),
    path("<int:pk>/secret/", views.new_secret, name="new_secret"),
    path("<int:pk>/delete/", views.delete_app, name="delete"),
]
