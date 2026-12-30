"""Which connections of this process are open, and whose sessions they rest on.

A WebSocket or an event stream goes on after the request that opened it was
verified. Whoever ends a session therefore asks here for the connections of its
user to be looked at again, now and not when their next look is due. What a
look is, and how a connection is closed, is for the adapter that opened it.
When a look is due, and what its answer means for the connection, is the same
for all of them.
"""

from __future__ import annotations

import logging
import os
import random
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any, Generic, NamedTuple, TypeVar

from .exceptions import SessionConfigurationError

logger = logging.getLogger("session_armor.session")
#: Logged when a look at a session raised something.
CHECK_FAILED = "SessionArmor could not check the session of an open connection"

#: The media types of responses that have no end of their own: server-sent
#: events, and pictures of which each replaces the one before.
LIVE_MEDIA_TYPES = ("text/event-stream", "multipart/x-mixed-replace")
#: What a check that failed says, in place of why the session is over.
FAILED = "session_evaluation_error"
_LONGEST_INTERVAL = 86_400
# How often in a row a session that cannot be checked is given another chance.
_CHANCES = 1
# How soon, in seconds, if it was to be checked because one had ended.
_SOON = 5
# A clock that runs a little ahead of another one must not make a look follow the other.
_SHORTEST_PAUSE = 0.05
_PART = r"[a-z0-9!#$%&'*+.^_`|~-]+"
_MEDIA_TYPE = re.compile(f"{_PART}/{_PART}")

_lock = threading.Lock()
_open: dict[str, set[Opened]] = {}
# Closed ones that are still in there.
_leaving: deque[Opened] = deque()
# How often connections had to be looked at.
_calls = 0


def _start_over() -> None:
    """A forked process has none of its parent's connections, and must not
    wait for a lock that a thread of its parent held at that moment."""

    global _lock
    _lock = threading.Lock()
    _open.clear()
    _leaving.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_start_over)


def _sweep() -> None:
    """Take the closed ones out. The caller holds the lock."""

    while _leaving:
        gone = _leaving.popleft()
        for subject in gone._subjects:
            opened = _open.get(subject)
            if opened is not None:
                opened.discard(gone)
                if not opened:
                    del _open[subject]


def _tidy() -> None:
    """Take the closed ones out, or leave it to whoever holds the lock now.

    That can be this very thread: Python may drop an abandoned connection, and
    close it, at any moment, also while the lock is held.
    """

    while _leaving and _lock.acquire(blocking=False):
        try:
            _sweep()
        finally:
            _lock.release()


def calls() -> int:
    """A number that changes whenever :func:`recheck` is called."""

    return _calls


class Opened:
    """An open connection, found by the subjects whose sessions it rests on.

    They are the user, and for an impersonated session its actor as well. An
    adapter can add the nonce of the session itself, to wake no other with it.
    """

    __slots__ = ("_alarm", "_subjects", "interval", "woken")

    def __init__(self, subjects: Iterable[str], interval: int, *, since: int | None = None) -> None:
        #: The longest time between two looks, in seconds.
        self.interval = interval
        self._alarm: Callable[[], object] | None = None
        self._subjects = frozenset(subjects)
        with _lock:
            _sweep()
            for subject in self._subjects:
                _open.setdefault(subject, set()).add(self)
            #: Whether a session of a subject was ended since the last look.
            #: With ``since``, what :func:`calls` returned before the session
            #: was verified, also if any session was before this was opened.
            self.woken = since is not None and since != _calls
        _tidy()

    def on_wake(self, alarm: Callable[[], object]) -> None:
        """Have ``alarm`` called when ``woken`` is set, from whichever thread.

        It may have been set before: look at it after this call.
        """

        with _lock:
            self._alarm = alarm

    def close(self) -> None:
        """The connection is gone. It can be called from anywhere, and again."""

        self._alarm = None
        _leaving.append(self)
        _tidy()


class Found(NamedTuple):
    """What a look at a session found."""

    #: Why it is over, or ``None``.
    violation: str | None
    #: The moment it times out if nobody uses it until then.
    until: float | None = None


_Look = TypeVar("_Look", covariant=True)


@dataclass(frozen=True, slots=True)
class Plan(Generic[_Look]):
    """How a connection is looked after."""

    opened: Opened
    #: Looks at the session again. Whatever it raises is a check that failed.
    look: Callable[[], _Look]
    #: Records that the connection is closed, and why.
    closed: Callable[[str], object]
    #: When the session times out, as far as is known when the connection opens.
    until: float | None


class Schedule:
    """When the session of a connection is looked at, and what comes of it."""

    __slots__ = ("_chances", "_due", "_opened", "_prompted")

    def __init__(self, plan: Plan[Any]) -> None:
        self._opened = plan.opened
        self._chances = _CHANCES
        self._prompted = False
        # Not all at the same moment: many clients come back together when a
        # server has been restarted.
        self._rest(plan.until, earliest=0.5)

    def _rest(self, until: float | None, *, earliest: float = 0.8) -> None:
        # Nothing secret depends on the number.
        pause = self._opened.interval * random.uniform(earliest, 1.0)  # nosec B311
        if until is not None:
            pause = min(pause, until - time.time())
        self._due = time.monotonic() + max(pause, _SHORTEST_PAUSE)

    def pause(self) -> float:
        """How many seconds it is until the next look. 0 if it is due."""

        return 0.0 if self._opened.woken else max(self._due - time.monotonic(), 0.0)

    def begin(self) -> None:
        """A look begins. What ends a session from now on makes another one necessary."""

        self._prompted = self._opened.woken
        self._opened.woken = False

    def judge(self, found: Found) -> str | None:
        """Why the connection has to be closed, or ``None`` until the next look."""

        violation, until = found
        if violation is None:
            self._chances = _CHANCES
        elif violation == FAILED and self._chances:
            # One failure may be a database that is being restarted.
            self._chances -= 1
            violation = None
            if self._prompted:
                until = time.time() + _SOON
        if violation is None:
            self._rest(until)
        return violation


def parts_until_over(parts: Iterable[Any], start: Callable[[], Plan[Found]]) -> Iterator[Any]:
    """The parts of a response that goes on, until its session is over.

    For a server that keeps a thread for each request. Nobody can stop an
    application there that waits for something to send, so the session is
    looked at when the application has a part, before that is sent.
    ``start`` is called when the first part is asked for.

    Nothing happens while nobody asks for one: a reader may go without a word.
    ``parts`` are closed with what is returned, whether one was asked for or not.
    """

    going = _until_over(parts, start)
    # A generator that has not begun would be closed without a word.
    next(going)
    return going


def _until_over(parts: Iterable[Any], start: Callable[[], Plan[Found]]) -> Iterator[Any]:
    plan: Plan[Found] | None = None
    try:
        yield None
        plan = start()
        schedule = Schedule(plan)
        for part in parts:
            if not schedule.pause():
                schedule.begin()
                try:
                    found = plan.look()
                except Exception:
                    logger.warning(CHECK_FAILED, exc_info=True)
                    found = Found(FAILED)
                violation = schedule.judge(found)
                if violation is not None:
                    plan.closed(violation)
                    return
            yield part
    finally:
        if plan is not None:
            plan.opened.close()
        close = getattr(parts, "close", None)
        if close is not None:
            close()


def check_interval(value: object, name: str = "recheck_interval") -> int | None:
    """The option, or :class:`~session_armor.SessionConfigurationError`."""

    if value is not None and (
        isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= _LONGEST_INTERVAL
    ):
        raise SessionConfigurationError(
            f"{name} must be None or a whole number of seconds from 1 to {_LONGEST_INTERVAL}."
        )
    return value


def media_type(content_type: str) -> str:
    """The media type a ``Content-Type`` header names, without its parameters."""

    return content_type.partition(";")[0].strip().lower()


def check_media_types(value: object, name: str = "live_media_types") -> frozenset[str]:
    """The option, or :class:`~session_armor.SessionConfigurationError`."""

    # A string would be read as a type for each letter.
    if not isinstance(value, Iterable) or isinstance(value, str | bytes):
        raise SessionConfigurationError(f"{name} must be a sequence of media types.")
    types = [each.lower() if isinstance(each, str) else each for each in value]
    if not all(isinstance(each, str) and _MEDIA_TYPE.fullmatch(each) for each in types):
        raise SessionConfigurationError(
            f'{name} must hold media types without parameters, such as "text/event-stream".'
        )
    return frozenset(types)


def recheck(subjects: Iterable[str]) -> int:
    """Have the open connections of ``subjects`` looked at now. Returns how many.

    From any thread. It does not wait for them.
    """

    global _calls
    with _lock:
        _sweep()
        _calls += 1
        found = {opened for subject in subjects for opened in _open.get(subject, ())}
        for opened in found:
            opened.woken = True
        alarms = [alarm for alarm in (opened._alarm for opened in found) if alarm is not None]
    _tidy()
    for alarm in alarms:
        try:
            alarm()
        except RuntimeError:
            # Its event loop has been closed, and the connection with it.
            logger.debug("SessionArmor could not wake a connection", exc_info=True)
    return len(found)
