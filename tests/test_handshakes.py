"""Which pages may open a WebSocket, and what is remembered of those that may not."""

from __future__ import annotations

import logging
import threading
from typing import Any

import pytest

from session_armor import SessionConfigurationError, _handshakes
from session_armor._handshakes import Lately, WebSocketOrigins

PLAIN, SECURE = "ws", "wss"


def allowed(
    sent: str | tuple[str, ...], reached: str, *listed: str, scheme: str = SECURE, **hosts: Any
) -> bool:
    values = (sent,) if isinstance(sent, str) else sent
    found = WebSocketOrigins(listed).foreign(values, scheme, hosts.get("hosts", (reached,)))
    assert found is None or found in (", ".join(values), values[0].rstrip("\n"))
    return found is None


# --- the pages of this site -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("page", "reached", "scheme"),
    [
        ("https://shop.example", "shop.example", SECURE),
        ("https://shop.example", "shop.example:443", SECURE),
        ("https://shop.example:443", "shop.example", SECURE),
        ("https://shop.example:8443", "shop.example:8443", SECURE),
        ("https://SHOP.example", "Shop.Example", SECURE),
        ("https://192.0.2.7:8443", "192.0.2.7:8443", SECURE),
        ("https://[2001:db8::7]", "[2001:db8::7]", SECURE),
        ("https://[2001:db8::7]:8443", "[2001:DB8::7]:8443", SECURE),
        ("https://my_service:8443", "my_service:8443", SECURE),
        ("http://localhost:8000", "localhost:8000", PLAIN),
        ("http://shop.example", "shop.example", PLAIN),
        ("http://shop.example", "shop.example:80", PLAIN),
        # A proxy ended TLS and did not say so.
        ("https://shop.example", "shop.example", PLAIN),
        ("https://shop.example:8443", "shop.example:8443", PLAIN),
        # Some programs that are no browser send where they connect to.
        ("wss://shop.example", "shop.example", SECURE),
        ("ws://localhost:8000", "localhost:8000", PLAIN),
    ],
)
def test_a_page_of_this_site(page: str, reached: str, scheme: str) -> None:
    assert allowed(page, reached, scheme=scheme)


@pytest.mark.parametrize(
    ("page", "reached", "scheme"),
    [
        ("https://evil.example", "shop.example", SECURE),
        ("https://www.shop.example", "shop.example", SECURE),
        ("https://example", "shop.example", SECURE),
        ("https://shop.example.evil.example", "shop.example", SECURE),
        ("https://evilshop.example", "shop.example", SECURE),
        ("https://shop.example:8443", "shop.example", SECURE),
        ("https://shop.example", "shop.example:8443", SECURE),
        ("http://localhost:5173", "localhost:8000", PLAIN),
        ("http://127.0.0.1:8000", "localhost:8000", PLAIN),
        ("https://shop.example:80", "shop.example", PLAIN),
        # Anybody on the way can have written a page that came without TLS.
        ("http://shop.example", "shop.example", SECURE),
        ("http://shop.example:443", "shop.example:443", SECURE),
        ("ws://shop.example", "shop.example", SECURE),
        # A frame without an origin, a file, an extension of the browser.
        ("null", "shop.example", SECURE),
        ("null", "null", SECURE),
        ("file://", "shop.example", PLAIN),
        ("chrome-extension://shop.example", "shop.example", PLAIN),
        # What no browser sends.
        ("", "shop.example", SECURE),
        ("shop.example", "shop.example", SECURE),
        ("https://shop.example/", "shop.example", SECURE),
        ("https://shop.example\n", "shop.example", SECURE),
        (" https://shop.example", "shop.example", SECURE),
        ("https://shop.example https://shop.example", "shop.example", SECURE),
        ("https://user@shop.example", "shop.example", SECURE),
        ("https://sh\u00f6p.example", "sh\u00f6p.example", SECURE),
        ("https://shop.example:", "shop.example", SECURE),
        ("https://shop.example:99999999", "shop.example", SECURE),
    ],
)
def test_a_page_of_another_site(page: str, reached: str, scheme: str) -> None:
    assert not allowed(page, reached, scheme=scheme)


@pytest.mark.parametrize(
    "hosts",
    [(), ("",), ("shop.example", "shop.example"), ("shop.example, shop.example",), ("a/b",)],
)
def test_a_handshake_that_does_not_say_which_site_it_is_for(hosts: tuple[str, ...]) -> None:
    assert not allowed("https://shop.example", "", hosts=hosts)
    assert allowed("https://shop.example", "", "https://shop.example", hosts=hosts)


def test_who_says_nothing_is_no_browser() -> None:
    assert allowed((), "shop.example")


def test_a_header_that_comes_twice_is_no_browsers() -> None:
    assert not allowed(("https://shop.example",) * 2, "shop.example", "https://shop.example")


# --- the pages of the sites that are listed ---------------------------------------------------


def test_the_pages_of_a_site_that_is_listed() -> None:
    listed = ("https://App.example.com", "http://localhost:5173", "https://admin.example.com:443")

    def may(page: str) -> bool:
        return allowed(page, "api.example.com", *listed)

    assert may("https://app.example.com") and may("https://admin.example.com")
    assert may("http://localhost:5173")  # Also if this site has TLS.
    assert may("https://api.example.com")  # This site itself needs no entry.
    for page in (
        "http://app.example.com",
        "https://app.example.com:8443",
        "https://x.app.example.com",
        "https://example.com",
        "http://localhost:5174",
        "http://localhost",
        "null",
    ):
        assert not may(page)


def test_the_apps_that_have_a_scheme_of_their_own() -> None:
    listed = ("capacitor://localhost", "chrome-extension://abcdefghijklmnop")
    for page in listed:
        assert allowed(page, "shop.example", *listed)
        assert not allowed(page, "shop.example")
    assert not allowed("chrome-extension://ponmlkjihgfedcba", "shop.example", *listed)
    assert not allowed("capacitor://localhost:80", "shop.example", *listed)


def test_all_subdomains_of_a_site() -> None:
    listed = ("https://*.example.com", "http://*.dev.example.com:5173")

    def may(page: str) -> bool:
        return allowed(page, "api.example.org", *listed)

    assert may("https://a.example.com") and may("https://b.a.example.com")
    assert may("http://a.dev.example.com:5173")
    for page in (
        "https://example.com",
        "https://.example.com",
        "https://evilexample.com",
        "https://a.example.com:8443",
        "https://a.example.com.evil.example",
        "http://a.example.com",
        "http://a.dev.example.com",
        "http://dev.example.com:5173",
    ):
        assert not may(page)


def test_the_pages_of_any_site() -> None:
    anybody = WebSocketOrigins(None)
    assert anybody.foreign(("https://evil.example",), SECURE, ("shop.example",)) is None
    assert anybody.foreign(("null", "null"), SECURE, ()) is None


@pytest.mark.parametrize(
    "listed",
    [
        "app.example.com",
        "https://app.example.com/",
        "https://app.example.com/chat",
        "https://",
        "https://b\u00fccher.example",
        "https://*",
        "https://*.com",
        "https://*.",
        "https://a.*.example.com",
        "*.example.com",
        "https://*.example.com/",
        "wss://app.example.com",
        "ws://localhost:5173",
        "null",
        "",
        " https://app.example.com",
        b"https://app.example.com",
        None,
        5,
    ],
)
def test_what_is_no_origin_is_refused(listed: object) -> None:
    with pytest.raises(SessionConfigurationError) as refused:
        WebSocketOrigins(["https://ok.example.com", listed])  # type: ignore[list-item]
    assert f"websocket_origins: {listed!r} is no origin" in str(refused.value)


def test_a_star_is_not_taken_for_everything() -> None:
    with pytest.raises(SessionConfigurationError, match="Set it to None"):
        WebSocketOrigins(["*"])
    with pytest.raises(SessionConfigurationError, match="a sequence"):
        WebSocketOrigins("https://app.example.com")


# --- what the log says ------------------------------------------------------------------------


def test_the_log_says_once_what_would_have_to_be_listed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    origins = WebSocketOrigins(())
    for _ in range(3):
        assert origins.foreign(("https://shop.example",), PLAIN, ("app:8000",))
    origins.foreign(("https://shop.example",), SECURE, ("app:8000",))
    origins.foreign(("https://evil.example",), SECURE, ())

    first, second, third = caplog.records
    assert (first.name, first.levelno) == ("session_armor.session", logging.WARNING)
    assert first.getMessage() == (
        "SessionArmor refused a WebSocket to a page of https://shop.example. The server takes "
        "this site for http://app:8000. If the page is yours, list its origin in "
        "websocket_origins, or have your proxy pass on the Host header as the browser sent it"
    )
    assert "for https://app:8000. If" in second.getMessage()
    assert "page of https://evil.example" in third.getMessage()


def test_what_a_handshake_says_is_one_short_line(caplog: pytest.LogCaptureFixture) -> None:
    sent = "https://evil.example\r\nAUDIT {}" + "x" * 500
    found = WebSocketOrigins(()).foreign((sent,), PLAIN, ("a\n" + "b" * 500,))
    assert found is not None and len(found) == 200 and found.isprintable()
    [line] = [each.getMessage() for each in caplog.records]
    assert line.isprintable() and len(line) < 700


# --- what happened lately ---------------------------------------------------------------------


def test_what_happened_lately_is_forgotten(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(_handshakes.time, "monotonic", lambda: now[0])
    lately = Lately(seconds=10, most=3)

    assert [lately.has(each) for each in (1, 2, 1, 2, 3)] == [False, False, True, True, False]
    # The oldest makes room.
    assert not lately.has(4)
    assert [lately.has(each) for each in (2, 3, 4)] == [True, True, True]
    assert not lately.has(1)
    now[0] += 9.9
    assert lately.has(1)
    now[0] += 0.2
    assert not lately.has(1)
    assert len(lately._known) == 1


def test_only_what_is_old_is_forgotten(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(_handshakes.time, "monotonic", lambda: now[0])
    lately = Lately(seconds=10)

    assert not lately.has("then")
    now[0] += 6
    assert not lately.has("now")
    now[0] += 6
    assert lately.has("now")
    assert not lately.has("then")


def test_things_are_told_apart_by_all_there_is_to_them() -> None:
    lately = Lately()
    for what in (("a", "b"), ("ab",), ("a",), ("a", None), (), ("b", "a")):
        assert not lately.has(*what)
        assert lately.has(*what)


def test_one_of_many_threads_is_the_first() -> None:
    lately = Lately()
    ready = threading.Barrier(8)
    first: list[bool] = []

    def see() -> None:
        ready.wait()
        first.extend(not lately.has(number) for number in range(200))

    threads = [threading.Thread(target=see) for _ in range(8)]
    for each in threads:
        each.start()
    for each in threads:
        each.join()
    assert sum(first) == 200
