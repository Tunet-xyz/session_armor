"""Django's cached database session engine, with a hash in place of the session key."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from django.conf import settings
from django.contrib.sessions.backends.cached_db import SessionStore as DjangoSessionStore
from django.core.cache import caches

from ._names import HashedCacheKeys
from ._rows import HashedRows

logger = logging.getLogger("session_armor.session")


# The name of the class is part of the salt the data is signed with: see db.py.
class SessionStore(HashedRows, HashedCacheKeys, DjangoSessionStore):
    """Keep sessions in Django's table and in the cache, each under a hash of its key."""

    @classmethod
    def _forget_plain(cls, keys: Sequence[str]) -> None:
        try:
            caches[settings.SESSION_CACHE_ALIAS].delete_many(
                [cls.cache_key_prefix + key for key in keys]
            )
        except Exception:
            # Nothing here reads them any more, and they expire by themselves.
            logger.warning(
                "SessionArmor could not delete session keys from the cache", exc_info=True
            )
