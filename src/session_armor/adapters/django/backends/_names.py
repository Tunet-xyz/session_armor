"""What a session is stored under in place of its key, for every engine here."""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence

from django.contrib.sessions.backends.base import SessionBase
from django.contrib.sessions.exceptions import SuspiciousSession

PREFIX = "sha256$"
_STORED_NAME = re.compile(r"sha256\$[a-z2-7]{32}")


def stored_name(session_key: str) -> str:
    """What the session with this key is stored under: a hash of the key.

    Django's keys are 32 random letters and digits. Nobody finds one by hashing
    guesses, so the hash needs no secret that would have to be rotated. The
    name has 160 bits of the SHA-256 digest, in characters that no database
    takes for each other, and its 39 characters fit the column Django has.
    """

    digest = hashlib.sha256(session_key.encode("utf-8", "surrogatepass")).digest()
    return PREFIX + base64.b32encode(digest[:20]).decode("ascii").lower()


def is_stored_name(value: object) -> bool:
    """Whether this is a name that a session is stored under, and so not a key."""

    return isinstance(value, str) and _STORED_NAME.fullmatch(value) is not None


class HashedNames(SessionBase):
    """Mixed into one of Django's engines: a session is stored under ``stored_name(key)``.

    ``session_key`` is the key, as ever, because the cookie is made from it.
    Only what the engine asks its table or its cache for is the stored name.
    """

    #: The stored name that was given in place of a key, if one was. No
    #: browser has one, so whoever sends it has read it somewhere.
    #: ``SessionSecurityMiddleware`` takes it from the session of a request.
    presented_name: str | None = None

    def _validate_session_key(self, key):
        if is_stored_name(key):
            self.presented_name = key
            return False
        return super()._validate_session_key(key)  # type: ignore[misc]

    def _need_a_key(self) -> None:
        """Refuse to pass for an empty session when a stored name was given.

        A script that ends sessions with ``SessionStore(row.session_key)`` for
        each row would otherwise end none of them, and nobody would notice.
        """

        if self.presented_name is not None and self.session_key is None:
            raise SuspiciousSession(
                "This is what a session is stored under, not its key, and it opens no "
                "session. SessionStore().delete() takes it and ends the session."
            )

    def _get_session(self, no_load=False):
        self._need_a_key()
        return super()._get_session(no_load)  # type: ignore[misc]

    _session = property(_get_session)

    async def _aget_session(self, no_load=False):
        self._need_a_key()
        return await super()._aget_session(no_load)  # type: ignore[misc]

    def _name(self, session_key: str) -> str:
        """What this session, which has this key, is stored under."""

        return stored_name(session_key)

    def _names(self, session_key: str | None = None) -> Sequence[str]:
        """Every name the session with this key can have, or this session."""

        key = self.session_key if session_key is None else session_key
        return (stored_name(key),) if key else ()

    def exists(self, session_key):
        # Not for a stored name: code that asks this about a cookie must not
        # hear that the hash of a key is as good as the key.
        if session_key is None or is_stored_name(session_key):
            return False
        for name in self._names(session_key):
            if super().exists(name):
                return True
        return False

    async def aexists(self, session_key):
        if session_key is None or is_stored_name(session_key):
            return False
        for name in self._names(session_key):
            if await super().aexists(name):
                return True
        return False

    def _names_to_delete(self, session_key: str | None) -> Sequence[str]:
        if session_key is None:
            self._need_a_key()
        elif is_stored_name(session_key):
            # Code that goes through the stored sessions, to end those of a
            # user, has their names and never sees a key.
            return (session_key,)
        return self._names(session_key)

    def delete(self, session_key=None):
        for name in self._names_to_delete(session_key):
            super().delete(name)

    async def adelete(self, session_key=None):
        for name in self._names_to_delete(session_key):
            await super().adelete(name)

    def stored_under(self, name: str) -> Mapping[str, object] | None:
        """The data the store has under this name, or ``None``.

        Of an expired session too, as long as it is there. This is for the
        audit log, when somebody sends a stored name: it is never the session
        of the request.
        """

        raise NotImplementedError


class HashedCacheKeys(HashedNames):
    """For the engines that keep sessions in a cache."""

    cache_key_prefix: str
    _get_or_create_session_key: Callable[[], str]
    _aget_or_create_session_key: Callable[[], Awaitable[str]]

    @property
    def cache_key(self) -> str:
        return self.cache_key_prefix + self._name(self._get_or_create_session_key())

    async def acache_key(self) -> str:
        return self.cache_key_prefix + self._name(await self._aget_or_create_session_key())
