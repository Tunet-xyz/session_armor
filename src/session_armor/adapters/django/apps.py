"""Optional Django app: registers SessionArmor's system checks."""

from __future__ import annotations

from django.apps import AppConfig


class SessionArmorConfig(AppConfig):
    """Add ``"session_armor.adapters.django"`` to ``INSTALLED_APPS`` to have
    ``manage.py check`` and ``check --deploy`` review the session setup."""

    name = "session_armor.adapters.django"
    label = "session_armor"
    verbose_name = "SessionArmor"

    def ready(self) -> None:
        from . import checks  # noqa: F401  (registers the checks)
