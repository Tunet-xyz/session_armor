"""Starlette's test client with a client address, on every supported release.

``TestClient(client=...)`` exists from Starlette 0.44. Setting the address in
the ASGI scope, where a server puts it, works on all of them.
"""

from __future__ import annotations

from typing import Any

from starlette.testclient import TestClient


def connected(app: Any, *, client: tuple[str, int], **options: Any) -> TestClient:
    """A test client whose requests come from ``client``, an address and a port."""

    async def served(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] in ("http", "websocket"):
            scope["client"] = client
        await app(scope, receive, send)

    return TestClient(served, **options)
