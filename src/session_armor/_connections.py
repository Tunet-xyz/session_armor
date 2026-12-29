"""Which connections of this process are open, and whose sessions they rest on.

A WebSocket or an event stream goes on after the request that opened it was
verified. Whoever ends a session therefore asks here for the connections of its
user to be looked at again, now and not when their next look is due. What a
look is, and how a connection is closed, is for the adapter that opened it.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable, Iterable

from .exceptions import SessionConfigurationError

logger = logging.getLogger("session_armor.session")

#: The media types of responses that have no end of their own: server-sent
#: events, and pictures of which each replaces the one before.
LIVE_MEDIA_TYPES = ("text/event-stream", "multipart/x-mixed-replace")
_LONGEST_INTERVAL = 86_400
_PART = r"[a-z0-9!#$%&'*+.^_`|~-]+"
_MEDIA_TYPE = re.compile(f"{_PART}/{_PART}")

_lock = threading.Lock()
_open: dict[str, set[Opened]] = {}


class Opened:
    """An open connection, found by the subjects whose sessions it rests on.

    They are the user, and for an impersonated session its actor as well.
    """

    __slots__ = ("_alarm", "_subjects", "interval", "woken")

    def __init__(self, subjects: Iterable[str], interval: int) -> None:
        #: The longest time between two looks, in seconds.
        self.interval = interval
        #: Whether a session of a subject was ended since the last look.
        self.woken = False
        self._alarm: Callable[[], object] | None = None
        self._subjects = frozenset(subjects)
        with _lock:
            for subject in self._subjects:
                _open.setdefault(subject, set()).add(self)

    def on_wake(self, alarm: Callable[[], object]) -> None:
        """Have ``alarm`` called when ``woken`` is set, from whichever thread.

        It may have been set before: look at it after this call.
        """

        with _lock:
            self._alarm = alarm

    def close(self) -> None:
        """The connection is gone."""

        with _lock:
            self._alarm = None
            for subject in self._subjects:
                opened = _open.get(subject)
                if opened is not None:
                    opened.discard(self)
                    if not opened:
                        del _open[subject]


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

    with _lock:
        found = {opened for subject in subjects for opened in _open.get(subject, ())}
        for opened in found:
            opened.woken = True
        alarms = [opened._alarm for opened in found if opened._alarm is not None]
    for alarm in alarms:
        try:
            alarm()
        except RuntimeError:
            # Its event loop has been closed, and the connection with it.
            logger.debug("SessionArmor could not wake a connection", exc_info=True)
    return len(found)
