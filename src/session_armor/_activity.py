"""Which requests show that the user is there, and what a page may ask.

A page that is left open goes on sending requests: it asks for news, and it
reconnects its event stream. If those counted as activity, no session of an
open page would ever time out. The adapters ask here which requests they are.
A page can also ask how long its session still lasts, which is no activity
either, so that it can warn the user in time.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import NamedTuple

from ._connections import media_type
from ._primitives import path_is_exempt
from .assurance import SessionAssurance
from .exceptions import SessionConfigurationError

#: What a browser's ``EventSource`` accepts, and nothing else, whenever it connects.
_EVENTS = "text/event-stream"
#: Asking changes nothing. A ``POST`` says that the user is there.
STATUS_METHODS = ("GET", "HEAD", "POST")


class TimeLeft(NamedTuple):
    """How many seconds a session has left. It ends with the first of the two."""

    #: Until it times out if nobody uses it. Activity starts it again.
    idle: float
    #: Until it ends in any case.
    absolute: float


class Deadlines(NamedTuple):
    """The same as moments, in seconds since the epoch."""

    idle: float
    absolute: float


def _check_path(path: object, name: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "?" in path or "#" in path:
        raise SessionConfigurationError(
            f"{name} must be an absolute URL path without a query or fragment."
        )
    return path


def check_passive_paths(paths: Iterable[str], name: str = "passive_paths") -> tuple[str, ...]:
    if isinstance(paths, str) or not isinstance(paths, Iterable):
        raise SessionConfigurationError(f"{name} must be a sequence of path prefixes.")
    return tuple(_check_path(path, f"Every one of {name}") for path in paths)


def check_status_path(path: str | None, name: str = "status_path") -> str | None:
    if path is None:
        return None
    if _check_path(path, name) == "/":
        raise SessionConfigurationError(f"{name} must be a path of its own, not the root path.")
    return path


def is_passive(path: str, paths: tuple[str, ...]) -> bool:
    """Whether the path is one of ``paths`` or below one, as with exempt paths."""

    return bool(paths) and path_is_exempt(path, paths)


def opens_events(method: str, accept: str) -> bool:
    """Whether a request is one that an ``EventSource`` makes, which connects
    by itself whenever it is cut off. The answer has the last word on it: see
    :func:`got_events`."""

    return method == "GET" and media_type(accept) == _EVENTS


def got_events(status: int, content_type: str) -> bool:
    """Whether the answer to such a request is one for an ``EventSource``:
    events, or none.

    Anybody can say that they want events. Whoever is given something else was
    not a page that reconnects, and that they used the session has to show.
    """

    return not 200 <= status < 300 or status == 204 or media_type(content_type) == _EVENTS


def deadlines(
    assurance: SessionAssurance, *, idle_timeout: int, absolute_timeout: int
) -> Deadlines | None:
    """When the session of the evidence times out if nobody uses it before,
    and when it ends in any case. ``None`` if it was not verified."""

    established, active = assurance.established_at, assurance.last_activity_at
    if not assurance.trusted or established is None or active is None:
        return None
    return Deadlines(
        active + idle_timeout,
        min(established + absolute_timeout, assurance.impersonation_expires_at or math.inf),
    )


def left_until(ends: Deadlines | None, now: float) -> TimeLeft | None:
    if ends is None:
        return None
    return TimeLeft(max(0.0, ends.idle - now), max(0.0, ends.absolute - now))


def page_status(left: TimeLeft | None) -> dict[str, bool | int]:
    """What a page is told that asks. Whole seconds, rather too few than too
    many, and to a visitor nothing of what became of a session."""

    if left is None:
        return {"signed_in": False}
    return {
        "signed_in": True,
        "idle_timeout_in": int(left.idle),
        "absolute_timeout_in": int(left.absolute),
    }
