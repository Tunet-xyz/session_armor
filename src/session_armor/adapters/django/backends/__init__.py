"""Django session engines that do not store the session key.

Django stores a session under its key, and the key is what the session cookie
holds. Whoever reads the session table, a backup or a replica of it, or a log
of its queries has the cookie of everyone who is signed in. These engines store
a session under a hash of its key: only the browser has the key.

Set ``SESSION_ENGINE`` to the one that corresponds to yours:

- ``session_armor.adapters.django.backends.db``
- ``session_armor.adapters.django.backends.cached_db``
- ``session_armor.adapters.django.backends.cache``

Each is Django's engine of the same name in every other respect, and an engine
of your own can extend it as it would extend Django's.
"""

from ._names import stored_name

__all__ = ["stored_name"]
