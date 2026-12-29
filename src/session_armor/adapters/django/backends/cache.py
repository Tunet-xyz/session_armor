"""Django's cache session engine, with a hash in place of the session key."""

from __future__ import annotations

from collections.abc import Mapping

from django.contrib.sessions.backends.cache import SessionStore as DjangoSessionStore
from django.core.cache.backends.base import BaseCache

from ._names import HashedCacheKeys


class SessionStore(HashedCacheKeys, DjangoSessionStore):
    """Keep sessions in the cache, each under a hash of its key."""

    _cache: BaseCache

    def stored_under(self, name: str) -> Mapping[str, object] | None:
        data: Mapping[str, object] | None = self._cache.get(self.cache_key_prefix + name)
        return data
