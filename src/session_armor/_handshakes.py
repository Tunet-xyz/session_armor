"""What the handshake of a WebSocket says of the page that makes it.

A browser lets a page of any site open a WebSocket to this one, sends the
cookies along that ``SameSite`` does not hold back, and lets the page read what
comes. What keeps a page from reading the answers to its requests does not
apply there. But the browser says which site the page is of, in the ``Origin``
header, and no page can change that.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable, Sequence
from typing import NamedTuple

from ._primitives import sanitize_for_log
from .exceptions import SessionConfigurationError

logger = logging.getLogger("session_armor.session")

#: Why the handshake of a page of another site is refused.
FOREIGN_ORIGIN = "foreign_origin"

_SECURE = ("https", "wss")
_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443}
_PLACE = r"(\[[0-9a-f:.]+\]|[a-z0-9._~-]+)(?::([0-9]{1,5}))?"
_ORIGIN = re.compile(rf"([a-z][a-z0-9+.-]*)://{_PLACE}")
_HOST = re.compile(_PLACE)


class _Origin(NamedTuple):
    scheme: str
    host: str
    #: ``None`` when it is not known what the scheme means without a port.
    port: int | None


def _origin(text: str) -> _Origin | None:
    found = _ORIGIN.fullmatch(text.lower()) if text.isascii() else None
    if found is None:
        return None
    scheme, host, port = found.groups()
    return _Origin(scheme, host, _PORTS.get(scheme) if port is None else int(port))


class WebSocketOrigins:
    """The pages that may open a WebSocket.

    They are the pages of this site and those of the origins that an
    application lists as the ``websocket_origins`` of an adapter. ``None`` in
    place of the list is for the pages of any site.
    """

    __slots__ = ("_above", "_anybody", "_listed", "_reported")

    def __init__(self, listed: Iterable[str] | None) -> None:
        if isinstance(listed, str):
            raise SessionConfigurationError("websocket_origins must be a sequence of origins.")
        self._anybody = listed is None
        self._listed: set[_Origin] = set()
        #: Those of which every subdomain is meant. The host starts with a dot.
        self._above: list[_Origin] = []
        #: The pages that the log has a line about.
        self._reported = Lately()
        for each in listed or ():
            self._add(each)

    def _add(self, listed: object) -> None:
        if listed == "*":
            raise SessionConfigurationError(
                'websocket_origins has no "*". Set it to None to let the pages of any site '
                "open WebSockets as whoever is signed in."
            )
        origin, subdomains = None, False
        if isinstance(listed, str):
            subdomains = "://*." in listed
            origin = _origin(listed.replace("://*.", "://", 1))
        if (
            origin is None
            or origin.scheme in ("ws", "wss")
            or (subdomains and "." not in origin.host.strip("."))
        ):
            raise SessionConfigurationError(
                f"websocket_origins: {listed!r} is no origin. List them as a browser sends "
                'them, such as "https://app.example.com", "http://localhost:5173", or '
                '"https://*.example.com" for the subdomains of one.'
            )
        if subdomains:
            self._above.append(origin._replace(host=f".{origin.host}"))
        else:
            self._listed.add(origin)

    def _has(self, page: _Origin) -> bool:
        return page in self._listed or any(
            (page.scheme, page.port) == (each.scheme, each.port)
            and len(page.host) > len(each.host)
            and page.host.endswith(each.host)
            for each in self._above
        )

    def foreign(self, sent: Sequence[str], scheme: str, hosts: Sequence[str]) -> str | None:
        """The origin of the page that makes a handshake, if it is of another site.

        ``sent`` are the values of the ``Origin`` header, ``hosts`` those of
        the ``Host`` header, and ``scheme`` is that of the connection. Whoever
        sends no ``Origin`` is no browser. The log says once in a while who was
        refused and what this site is taken for.
        """

        if self._anybody or not sent:
            return None
        page = _origin(sent[0]) if len(sent) == 1 else None
        if page is not None and (_is_own(page, scheme, hosts) or self._has(page)):
            return None
        origin = sanitize_for_log(", ".join(sent), max_length=200)
        own = f"{'https' if scheme in _SECURE else 'http'}://{', '.join(hosts)}"
        if not self._reported.has(origin, own):
            logger.warning(
                "SessionArmor refused a WebSocket to a page of %s. The server takes this site "
                "for %s. If the page is yours, list its origin in websocket_origins, or have "
                "your proxy pass on the Host header as the browser sent it",
                origin,
                sanitize_for_log(own, max_length=200),
            )
        return origin


def _is_own(page: _Origin, scheme: str, hosts: Sequence[str]) -> bool:
    """Whether a page is of the site that the handshake was sent to.

    A proxy that ends TLS may not say so, and then a page with ``https`` asks
    over what looks like a plain connection. The other way round it is no page
    of this site: anybody on the way could have written one that came without
    TLS.
    """

    if page.scheme not in _PORTS or (scheme in _SECURE and page.scheme not in _SECURE):
        return False
    reached = _HOST.fullmatch(hosts[0].lower()) if len(hosts) == 1 else None
    if reached is None:
        return False
    host, port = reached.groups()
    return (page.host, page.port) == (host, _PORTS[page.scheme] if port is None else int(port))


class Lately:
    """Remembers for a while what happened, by its hash.

    A page whose WebSocket is refused asks again and again, for as long as it
    is open and as often as its author liked. That is one event for a while.
    """

    __slots__ = ("_known", "_lock", "_most", "_seconds")

    def __init__(self, seconds: float = 600, most: int = 10_000) -> None:
        self._seconds = seconds
        self._most = most
        self._lock = threading.Lock()
        #: Until when each is remembered, the oldest first.
        self._known: OrderedDict[int, float] = OrderedDict()

    def has(self, *what: object) -> bool:
        """Whether it happened lately. From now on it has."""

        # The hash, so that no key of a session is kept.
        key = hash(what)
        now = time.monotonic()
        with self._lock:
            while self._known and next(iter(self._known.values())) <= now:
                self._known.popitem(last=False)
            if key in self._known:
                return True
            if len(self._known) >= self._most:
                self._known.popitem(last=False)
            self._known[key] = now + self._seconds
            return False
