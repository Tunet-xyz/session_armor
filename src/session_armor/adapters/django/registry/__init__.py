"""Optional Django app: session records in the database.

Add ``"session_armor.adapters.django.registry"`` to ``INSTALLED_APPS``, run
``migrate``, and set::

    SESSION_ARMOR_REGISTRY = (
        "session_armor.adapters.django.registry.store.DatabaseSessionRegistry"
    )

Nothing here is imported unless the app is installed.
"""
