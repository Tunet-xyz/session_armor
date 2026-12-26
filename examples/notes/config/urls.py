from django.contrib.auth import views as auth_views
from django.urls import path
from notes import views

urlpatterns = [
    path("login/", auth_views.LoginView.as_view(), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("", views.note_list, name="note-list"),
    path("notes/<int:note_id>/", views.note_detail, name="note-detail"),
    path("notes/<int:note_id>/delete/", views.note_delete, name="note-delete"),
]
