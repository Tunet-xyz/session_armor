"""Which sessions a request was served on, and which of them it dropped.

An application can end a session without telling anyone: it clears the session
mapping, or stores another user in it. An adapter therefore compares, once a
request is answered, what the mapping has held with what it holds now. A
session that is gone has ended: its record is removed, and an audit event says
so.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass

from .impersonation import Grant

#: Why a session ended in the browser it was used in, as ``session.ended`` says
#: it: the user signed out, or another session took its place.
SIGNED_OUT = "signed_out"
REPLACED = "replaced"
#: On a Django request, for the request audit: the user and the identifier of
#: the session it is served on, or a function that finds them.
REQUEST_SESSION = "_session_armor_session"


@dataclass(frozen=True, slots=True)
class Served:
    """A session whose state is authentic, with what its last event has to say."""

    #: The user it is a session of.
    subject: str
    nonce: str
    #: What evidence calls it, or ``None`` when nobody can tell which of
    #: several state keys it was named with.
    identifier: str | None
    #: For an impersonated session: who uses it, why and until when.
    grant: Grant | None = None

    @property
    def owner(self) -> str:
        """The subject its record is kept under: an impersonated session's is
        its actor's."""

        return self.subject if self.grant is None else self.grant.actor


class Watch:
    """What a request's session mapping has held while the request is answered.

    An adapter opens a watch for each request, and the engine notes in it the
    sessions it verifies, establishes and ends in that mapping. A guard can
    also be asked about another mapping, whose sessions are not the request's
    to end: those are not noted. ``mapping`` finds the request's own one, or
    returns ``None`` where there is none to be found.
    """

    __slots__ = ("_closed", "_outer", "ended", "mapping", "sessions")

    def __init__(self, mapping: Callable[[], Mapping[str, object] | None]) -> None:
        self.mapping = mapping
        self.sessions: dict[str, Served] = {}
        #: The nonces of the sessions that ended in this request.
        self.ended: set[str] = set()
        self._closed = False
        # A request can be answered inside another one: an application that is
        # mounted in another can have an adapter of its own, and a view can
        # make a request itself.
        self._outer = _open(_innermost.get())
        _innermost.set(self)

    @property
    def nested(self) -> bool:
        return self._outer is not None

    def close(self) -> None:
        """The request is over. That can be noticed in any order, and in
        another thread or task than the one that opened the watch."""

        self._closed = True
        _innermost.set(_open(_innermost.get()))

    def dropped(self) -> list[Served]:
        """The sessions the mapping no longer holds. Reads it only if there were any."""

        session = self.mapping() if self.sessions else None
        if session is None:
            return []
        current = session.get("_sa_nonce")
        return [served for nonce, served in self.sessions.items() if nonce != current]


_innermost: ContextVar[Watch | None] = ContextVar("session_armor_watch", default=None)


def _open(watch: Watch | None) -> Watch | None:
    """This watch, or the nearest one around it that is not closed."""

    while watch is not None and watch._closed:
        watch = watch._outer
    return watch


def _watches() -> Iterator[Watch]:
    watch = _open(_innermost.get())
    while watch is not None:
        yield watch
        watch = _open(watch._outer)


def is_watched(session: Mapping[str, object]) -> bool:
    return any(watch.mapping() is session for watch in _watches())


def note(session: Mapping[str, object], served: Served) -> None:
    """The mapping holds this session."""

    for watch in _watches():
        if watch.mapping() is session:
            watch.sessions[served.nonce] = served


def accounted_for(nonce: object) -> None:
    """The audit log says what became of this session, which is over: nothing
    is left to notice."""

    for watch in _watches():
        if isinstance(nonce, str):
            watch.sessions.pop(nonce, None)
            watch.ended.add(nonce)
