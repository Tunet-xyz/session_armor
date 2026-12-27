"""App configuration for the database session registry."""

from __future__ import annotations

from django.apps import AppConfig


class SessionRegistryConfig(AppConfig):
    name = "session_armor.adapters.django.registry"
    label = "session_armor_registry"
    verbose_name = "SessionArmor session records"
    default_auto_field = "django.db.models.BigAutoField"
