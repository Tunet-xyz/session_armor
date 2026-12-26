from django.apps import AppConfig
from django.contrib.auth.signals import user_logged_in


class NotesConfig(AppConfig):
    name = "notes"

    def ready(self) -> None:
        from session_armor.adapters.django import SessionSecurityMiddleware

        # Every sign-in binds the new session to this client and this user.
        user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)
