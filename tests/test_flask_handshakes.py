"""Whose pages get a WebSocket of a Flask application."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

import pytest

pytest.importorskip("flask")

from flask import g, session  # noqa: E402
from flask.testing import FlaskClient  # noqa: E402

from session_armor import SessionConfigurationError, SessionIdentity  # noqa: E402

from .test_flask_live import (  # noqa: E402
    HANDSHAKE,
    UA,
    Site,
    audit,  # noqa: F401
    elsewhere,
    stored,  # noqa: F401
)

SHOP = "https://shop.example"
APP = "https://app.example.com"
EVIL = "https://evil.example"

Audit = Callable[[], list[dict[str, Any]]]


class Shop(Site):
    """A site whose WebSockets are at ``/ws``, and what it knew of who asked for one."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.served: list[str] = []

        @self.app.route("/ws", websocket=True)
        @self.app.route("/public/ws", websocket=True)
        def chat() -> str:
            self.served.append(g.session_assurance.reason)
            return ""

        @self.app.post("/as/<name>")
        def become(name: str) -> str:
            self.armor.impersonate(SessionIdentity("staff"), SessionIdentity(name), reason="t-1")
            session["user"] = name
            return ""

    def browser(self, name: str | None = "alice") -> FlaskClient:
        browser = self.app.test_client()
        if name is not None:
            assert visit(browser, f"/login/{name}", method="POST").status_code == 200
        return browser


def visit(browser: FlaskClient, path: str = "/page", method: str = "GET", **headers: str) -> Any:
    return elsewhere(browser.open, path, method=method, headers={**UA, **headers}, base_url=SHOP)


def ask(browser: FlaskClient, *origins: str, path: str = "/ws", site: str = SHOP, **headers: str):
    """What the browser is told."""

    sent = [*{**HANDSHAKE, **headers}.items(), *(("Origin", origin) for origin in origins)]
    return elsewhere(browser.get, path, headers=sent, base_url=site)


def status(browser: FlaskClient, *origins: str, **how: Any) -> int:
    return int(ask(browser, *origins, **how).status_code)


# -- whose pages --------------------------------------------------------------


@pytest.mark.parametrize("name", ["alice", None])
def test_a_page_of_another_site_gets_none(name: str | None) -> None:
    site = Shop()
    browser = site.browser(name)

    assert status(browser, SHOP) == 200
    assert status(browser) == 200  # No browser.
    for origins in ((EVIL,), ("null",), (f"{SHOP}:8443",), ("http://shop.example",), (SHOP, SHOP)):
        assert status(browser, *origins) == 403
    assert site.served == ["validated" if name else "unauthenticated"] * 2


def test_the_scheme_and_the_host_are_those_of_the_request() -> None:
    browser = Shop().browser()
    here = "http://localhost:5000"
    assert status(browser, here, site=here) == 200
    assert status(browser, "http://localhost:5173", site=here) == 403
    # Behind a proxy that does not say that it ended TLS.
    assert status(browser, SHOP, site="http://shop.example") == 200
    # And behind one that does not say what it was asked for.
    assert status(browser, SHOP, site="https://127.0.0.1:8000") == 403


def test_the_pages_of_the_sites_that_are_listed_get_one() -> None:
    browser = Shop(websocket_origins=[APP, "https://*.example.org"]).browser()
    for page, expected in {
        SHOP: 200,
        APP: 200,
        "https://a.example.org": 200,
        "https://example.org": 403,
        EVIL: 403,
    }.items():
        assert status(browser, page) == expected, page


def test_none_is_for_the_pages_of_any_site() -> None:
    browser = Shop(websocket_origins=None).browser()
    assert status(browser, EVIL) == status(browser, "null") == 200
    # That is all it turns off.
    assert status(browser, EVIL, **{"User-Agent": "Thief/1.0"}) == 401


def test_on_exempt_paths_nobody_asks() -> None:
    site = Shop(exempt_paths=("/public/",))
    assert status(site.browser(), EVIL, path="/public/ws") == 200
    assert site.served == ["exempt_path"]


def test_requests_are_left_to_what_browsers_and_other_extensions_do_about_them() -> None:
    browser = Shop().browser()
    answer = visit(browser, Origin=EVIL)
    assert (answer.status_code, answer.get_json()) == (200, "validated")


@pytest.mark.parametrize("listed", [APP, ["*"], ["app.example.com"], ["wss://app.example.com"]])
def test_a_list_that_would_not_do_what_it_says_is_refused(listed: Any) -> None:
    with pytest.raises(SessionConfigurationError, match="websocket_origins"):
        Site(websocket_origins=listed)


# -- what a refusal does ------------------------------------------------------


@pytest.mark.parametrize("registered", [True, False])
def test_a_refusal_says_who_it_was_and_ends_nothing(
    audit: Audit,  # noqa: F811
    stored: bool,  # noqa: F811
    registered: bool,
) -> None:
    site = Shop(stored=stored, registered=registered)
    browser = site.browser()
    [began] = audit()
    kept = site.registry.records("alice") if site.registry is not None else ()
    before = {sid: dict(held) for sid, held in site.store.sessions.items()}

    for _ in range(3):
        refused = ask(browser, EVIL)
        assert (refused.status_code, refused.get_data()) == (403, b"")
        assert "Set-Cookie" not in refused.headers or stored

    [event] = audit()
    assert event == {
        "event": "session.connection_refused",
        "reason": "foreign_origin",
        "origin": EVIL,
        "connection": "websocket",
        "uid": "alice",
        "sid": began["sid"],
        "ip_hash": began["ip_hash"],
    }
    assert site.served == []
    assert site.store.sessions == before
    if site.registry is not None:
        assert site.registry.records("alice") == kept
    assert visit(browser).get_json() == "validated"
    assert audit() == []


def test_a_page_of_another_site_does_not_sign_anybody_out(audit: Audit) -> None:  # noqa: F811
    """Not even with a session that a request would be the end of."""

    site = Shop()
    browser = site.browser()
    audit()

    refused = ask(browser, EVIL, **{"User-Agent": "Thief/1.0"})

    assert refused.status_code == 403 and "Set-Cookie" not in refused.headers
    assert [event["reason"] for event in audit()] == ["foreign_origin"]
    assert visit(browser).get_json() == "validated"


def test_a_visitor_who_is_refused_is_a_line_in_the_log(
    audit: Audit,  # noqa: F811
    caplog: pytest.LogCaptureFixture,
) -> None:
    browser = Shop().browser(None)
    for _ in range(3):
        assert status(browser, EVIL) == 403

    [line] = [each for each in caplog.records if each.name == "session_armor.session"]
    assert line.levelno == logging.WARNING
    assert f"to a page of {EVIL}. The server takes this site for {SHOP}. If" in line.getMessage()
    assert audit() == []


def test_a_session_that_cannot_be_used_opens_nothing_and_goes_on(
    audit: Audit,  # noqa: F811
    stored: bool,  # noqa: F811
) -> None:
    asked: list[str] = []
    site = Shop(stored=stored, on_violation=asked.append, login_url="/login")
    browser = site.browser()
    [began] = audit()

    for _ in range(2):
        # Nobody follows a handshake to a login page.
        refused = ask(browser, SHOP, **{"User-Agent": "Thief/1.0"})
        assert (refused.status_code, refused.get_data()) == (401, b"")

    [event] = audit()
    assert (event["event"], event["sid"]) == ("session.connection_refused", began["sid"])
    assert (event["reason"], event["factors"]) == ("fingerprint_mismatch", ["user_agent"])
    assert asked == [] and site.served == []
    assert visit(browser).get_json() == "validated"


def test_a_client_that_is_only_observed_is_reported_once(
    audit: Audit,  # noqa: F811
    stored: bool,  # noqa: F811
) -> None:
    told: list[tuple[str, ...]] = []
    site = Shop(
        stored=stored, config={"binding_enforcement": "observe"}, on_binding_change=told.append
    )
    browser = site.browser()
    audit()

    # The WebSocket cannot store what the session is bound to now.
    for _ in range(3):
        assert status(browser, SHOP, **{"User-Agent": "Phone/2.0"}) == 200
    assert status(browser, SHOP) == 200

    assert [(each["event"], each["factors"]) for each in audit()] == [
        ("session.binding_changed", ["user_agent"])
    ]
    assert told == [("user_agent",)] and site.served == ["validated"] * 4


def test_a_websocket_at_the_status_path_is_one() -> None:
    site = Shop(status_path="/ws")
    browser = site.browser()
    assert (status(browser, SHOP), status(browser, EVIL), site.served) == (200, 403, ["validated"])
    assert visit(browser, "/ws").get_json()["signed_in"] is True


def test_the_event_names_who_uses_the_session_of_somebody_else(
    audit: Audit,  # noqa: F811
) -> None:
    browser = Shop().browser("staff")
    assert visit(browser, "/as/alice", method="POST").status_code == 200
    audit()

    assert status(browser, SHOP) == 200 and status(browser, EVIL) == 403
    [event] = audit()
    assert (event["uid"], event["actor"]) == ("alice", "staff")
