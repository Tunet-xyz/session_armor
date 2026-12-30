"""WebSockets of a Django site open and close with the session of their user."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections.abc import Callable, Iterator
from importlib import import_module
from typing import Any

import pytest
from asgiref.sync import async_to_sync
from django.contrib.auth.models import AnonymousUser
from django.contrib.sessions.models import Session
from django.core.handlers.asgi import ASGIRequest
from django.db import OperationalError, connection, connections, transaction
from django.middleware.csrf import CsrfViewMiddleware
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext

from session_armor import SessionConfigurationError, _connections, _live
from session_armor.adapters.django import SessionSecurityMiddleware, sessions
from session_armor.adapters.django.websockets import SessionSecurityWebSocketMiddleware
from session_armor.registry import InMemorySessionRegistry
from tests import live_site
from tests.live_site import (
    CLOSED,
    COOKIES,
    DATABASE,
    LONG,
    MIDDLEWARE,
    OVER,
    RECORDS,
    STORES,
    Echo,
    Socket,
    browser,
    change_address,
    deactivate,
    delete,
    elsewhere,
    opens,
    recorded,
    run,
    set_password,
    signed_in,
    stored,
    until,
    user,
)

# Another thread, with a database connection of its own, sees what is committed.
pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture(autouse=True)
def site(tmp_path) -> Iterator[None]:
    with live_site.site(tmp_path):
        yield


@pytest.fixture(autouse=True)
def people(site) -> dict[str, str]:
    """The identifier of each user."""

    return live_site.create_people()


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Callable[[], list[dict]]:
    return live_site.audited(caplog)


# --- who gets a WebSocket ---------------------------------------------------------------------


@pytest.mark.parametrize("registry", [None, InMemorySessionRegistry, RECORDS])
@pytest.mark.parametrize("engine", STORES)
def test_a_user_who_is_signed_in_gets_a_websocket(people, audit, engine, registry) -> None:
    started = time.time()

    async def scenario() -> None:
        socket = await Socket(http).opened()

        scope = socket.app.scope
        assert socket.heard == ["hello alice"]
        # Loaded already: an application cannot wait for the database in between.
        assert scope["user"].email == "alice@example.com"
        assert scope["session"]["_auth_user_id"] == people["alice"]
        assert scope["cookies"]["sessionid"] == http.cookies["sessionid"].value
        assert socket.evidence.trusted
        assert socket.evidence.subject_identifier == people["alice"]
        assert started < socket.evidence.verified_at < time.time()

        socket.say("news")
        await until(lambda: len(socket.heard) == 2)
        assert socket.heard[-1] == "NEWS"
        socket.leave()
        await socket.done()
        assert socket.app.log == [("websocket.disconnect", 1001)]

    store = registry() if isinstance(registry, type) else registry
    with override_settings(SESSION_ENGINE=engine, SESSION_ARMOR_REGISTRY=store):
        http = signed_in()
        audit()
        run(scenario)

    assert audit() == []


@pytest.mark.parametrize("interval", [None, LONG])
def test_a_handshake_and_a_message_change_nothing(interval) -> None:
    """They are no activity of the user, whose session can time out."""

    from session_armor.adapters.django.registry.models import SessionEntry

    def kept() -> tuple[Any, ...]:
        (row,) = Session.objects.all()
        (record,) = SessionEntry.objects.all()
        return row.session_key, row.session_data, row.expire_date, record.last_seen_at

    async def scenario() -> None:
        before = await elsewhere(kept)
        socket = await Socket(http).opened()
        socket.say("news")
        await until(lambda: len(socket.heard) == 2)
        assert not socket.app.scope["session"].modified
        assert socket.evidence.last_activity_at < socket.evidence.verified_at
        socket.leave()
        await socket.done()
        assert await elsewhere(kept) == before

    with override_settings(
        SESSION_ARMOR_RECHECK_INTERVAL=interval,
        SESSION_ARMOR_REGISTRY=RECORDS,
        SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL=0,
    ):
        http = signed_in()
        run(scenario)


def test_the_state_of_the_server_is_passed_on_and_not_written_to() -> None:
    async def scenario() -> None:
        socket = Socket(http, scope={"state": state})
        await socket.opened()
        assert socket.app.scope["state"]["pool"] is state["pool"]
        socket.leave()
        await socket.done()
        assert set(state) == {"pool"}

    http, state = signed_in(), {"pool": object()}
    run(scenario)


def nobody() -> Client:
    return browser()


def somebody_unknown() -> Client:
    http = browser()
    http.cookies["sessionid"] = "a" * 32
    return http


def somebody_who_has_left() -> Client:
    http = signed_in()
    key = http.cookies["sessionid"].value
    http.get("/sign-out/")
    http.cookies["sessionid"] = key
    return http


def somebody_without_an_account() -> Client:
    http = signed_in()
    deactivate()
    return http


VISITORS = [nobody, somebody_unknown, somebody_who_has_left, somebody_without_an_account]


@pytest.mark.parametrize("engine", STORES)
@pytest.mark.parametrize("visitor", VISITORS)
def test_nobody_else_gets_one(audit, visitor, engine) -> None:
    with override_settings(SESSION_ENGINE=engine):
        http = visitor()
        audit()

        assert not opens(http)

    assert audit() == []


@pytest.mark.parametrize("visitor", VISITORS)
def test_visitors_can_be_let_in(visitor) -> None:
    async def scenario() -> None:
        socket = await Socket(http, allow_anonymous=True).opened()
        assert socket.heard == ["hello AnonymousUser"]
        assert socket.app.scope["user"] == AnonymousUser()
        assert socket.app.scope["session"].get("theme") is None
        assert not socket.evidence.trusted
        assert socket.evidence.reason == "unauthenticated"
        # There is no session whose end would close it.
        assert _connections._open == {}
        socket.leave()
        await socket.done()

    http = visitor()
    run(scenario)


def test_a_visitor_has_what_the_session_knows_of_them() -> None:
    async def scenario() -> None:
        socket = await Socket(http, allow_anonymous=True).opened()
        assert socket.app.scope["session"]["theme"] == "dark"
        socket.leave()
        await socket.done()

    http = browser()
    kept = import_module(DATABASE).SessionStore()
    kept["theme"] = "dark"
    kept.save()
    http.cookies["sessionid"] = kept.session_key
    run(scenario)


# --- a session that cannot be used ------------------------------------------------------------


def change(http: Client, **values: Any) -> None:
    """Write to the browser's session in the store."""

    session = stored(http)
    for name, value in values.items():
        if value is None:
            del session[name]
        else:
            session[name] = value
    session.save()


def unbound(http: Client) -> None:
    session = stored(http)
    for name in [each for each in session.keys() if each.startswith("_sa_")]:
        del session[name]
    session.save()


def torn(http: Client) -> None:
    change(http, _sa_version=None)


def incomplete(http: Client) -> None:
    change(http, _sa_claims_mac=None)


def forged(http: Client) -> None:
    change(http, _sa_started_at=stored(http)["_sa_started_at"] - 1)


def old_version(http: Client) -> None:
    change(http, _sa_version=0)


def recordless(http: Client) -> None:
    ledger = sessions._instance(SessionSecurityMiddleware)._book().ledger
    for record in ledger.records(str(user().pk)):
        ledger.registry.remove(record.subject, record.session_identifier)


@pytest.mark.parametrize(
    ("happens", "reason", "named"),
    [
        (unbound, "session_not_established", False),
        (torn, "partial_security_state", False),
        (incomplete, "partial_security_state", False),
        (forged, "state_integrity_failure", False),
        (old_version, "unsupported_security_state", False),
        (lambda _http: change_address(), "claim_drift", True),
        (recordless, "session_ended", True),
    ],
    ids=["unbound", "torn", "incomplete", "forged", "old version", "claims", "no record"],
)
def test_a_user_whose_session_cannot_be_used_gets_none(
    people, audit, caplog, happens, reason, named
) -> None:
    with recorded():
        http = signed_in()
        (began,) = audit()
        happens(http)
        before = dict(stored(http).items())
        audit()

        assert not opens(http)

        (written,) = [each for each in caplog.records if each.name == "security.audit"]
        assert written.levelno == logging.WARNING
        assert written.getMessage().startswith("AUDIT_DENIED ")
        assert audit() == [
            {
                "event": "session.connection_refused",
                "reason": reason,
                "connection": "websocket",
                "uid": people["alice"],
                "ip_hash": began["ip_hash"],
                **({"sid": began["sid"]} if named else {}),
            }
        ]
        # That is for a request to do, whose answer can take the cookie away.
        assert dict(stored(http).items()) == before


@pytest.mark.parametrize(
    ("limits", "reason"),
    [
        ({"SESSION_ARMOR_IDLE_TIMEOUT": 1}, "idle_timeout"),
        ({"SESSION_ARMOR_ABSOLUTE_TIMEOUT": 1}, "absolute_timeout"),
    ],
)
def test_a_user_whose_session_has_timed_out_gets_none(audit, caplog, limits, reason) -> None:
    with recorded(), override_settings(**limits):
        http = signed_in()
        (began,) = audit()
        time.sleep(1.1)

        assert not opens(http)

        # Nothing that anybody has to look into.
        (written,) = [each for each in caplog.records if each.name == "security.audit"]
        assert written.levelno == logging.INFO
        assert written.getMessage().startswith("AUDIT ")
        (refused,) = audit()
        assert refused["event"] == "session.connection_refused"
        assert (refused["reason"], refused["sid"]) == (reason, began["sid"])
        assert http.get("/me/").url.startswith("/login")
        (terminated,) = audit()
        assert (terminated["event"], terminated["reason"]) == ("session.terminated", reason)


def test_an_old_copy_of_a_cookie_that_holds_the_session_opens_nothing(audit) -> None:
    """The session goes on, but nobody could make a request with this copy."""

    with (
        recorded(),
        override_settings(
            SESSION_ENGINE=COOKIES,
            SESSION_ARMOR_IDLE_TIMEOUT=2,
            SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL=1,
        ),
    ):
        http = signed_in()
        copy = browser()
        copy.cookies["sessionid"] = http.cookies["sessionid"].value
        for _ in range(3):
            time.sleep(0.8)
            assert http.get("/me/").json()["user"] == "alice"
        audit()

        assert opens(http)
        assert audit() == []
        assert not opens(copy)
        (refused,) = audit()
        assert (refused["event"], refused["reason"]) == (
            "session.connection_refused",
            "idle_timeout",
        )
        assert copy.get("/me/").url.startswith("/login")


@pytest.mark.parametrize(
    ("client", "factors"),
    [
        ({"agent": "Phone/2.0"}, ["user_agent"]),
        ({"address": "198.51.100.9"}, ["ip"]),
        ({"agent": "Phone/2.0", "address": "198.51.100.9"}, ["ip", "user_agent"]),
    ],
)
def test_another_client_with_the_cookie_of_a_user_gets_none(audit, client, factors) -> None:
    """And the user stays signed in: whoever has the cookie could sign them out."""

    with recorded():
        http = signed_in()
        (began,) = audit()

        assert not opens(http, **client)

        (refused,) = audit()
        assert (refused["reason"], refused["sid"]) == ("fingerprint_mismatch", began["sid"])
        assert refused["factors"] == factors
        assert (refused["ip_hash"] == began["ip_hash"]) is ("ip" not in factors)
        assert opens(http)
        assert http.get("/me/").json()["user"] == "alice"


class Told(SessionSecurityMiddleware):
    told: list[tuple[str, tuple[str, ...]]] = []
    fails = False

    def on_binding_change(self, request, factors) -> None:
        self.told.append((request.path, tuple(factors)))
        if self.fails:
            raise ValueError("no")


@pytest.mark.parametrize("fails", [False, True])
def test_a_change_that_is_only_observed_is_reported_and_left_for_the_next_request(
    audit, caplog, monkeypatch, fails
) -> None:
    monkeypatch.setattr(Told, "told", [])
    monkeypatch.setattr(Told, "fails", fails)

    async def scenario() -> None:
        app = Echo()
        served = SessionSecurityWebSocketMiddleware(app, middleware=Told)
        # A page that is cut off comes back.
        for agent in ("Phone/2.0", "Phone/2.0", live_site.UA):
            socket = await Socket(http, app=app, served=served, agent=agent).opened()
            # The first time says it.
            assert len(Told.told) == 1
            assert socket.evidence.trusted and socket.evidence.binding_factors == ()
            socket.leave()
            await socket.done()

    with recorded(), override_settings(SESSION_ARMOR_BINDING_ENFORCEMENT="observe"):
        http = signed_in()
        (began,) = audit()
        before = dict(stored(http).items())

        run(scenario)
        assert ("SessionArmor binding-change hook failed" in caplog.text) is fails
        (changed,) = audit()
        assert (changed["event"], changed["sid"]) == ("session.binding_changed", began["sid"])
        assert changed["factors"] == ["user_agent"]
        assert Told.told == [("/ws/", ("user_agent",))]
        # It is still bound to the client that signed in.
        assert dict(stored(http).items()) == before

        http.get("/me/", HTTP_USER_AGENT="Phone/2.0")
        assert [each["event"] for each in audit()] == ["session.binding_changed"]
        assert opens(http, agent="Phone/2.0")
        assert audit() == []


class Unreachable(InMemorySessionRegistry):
    broken = False

    def get(self, *what: Any) -> Any:
        if self.broken:
            raise ConnectionError("the registry is down")
        return super().get(*what)


def test_a_session_that_cannot_be_checked_gets_none(audit, caplog) -> None:
    registry = Unreachable()
    with override_settings(SESSION_ARMOR_REGISTRY=registry):
        http = signed_in()
        audit()
        registry.broken = True

        assert not opens(http)

        (why,) = [each for each in caplog.records if each.name == "session_armor.session"]
        assert why.getMessage() == "SessionArmor session evaluation failed"
        assert why.exc_info
        (refused,) = audit()
        assert refused["reason"] == "session_evaluation_error"

        registry.broken = False
        assert opens(http)


def test_a_wrong_setting_is_an_error_and_no_refusal() -> None:
    http = signed_in()

    async def scenario() -> None:
        with pytest.raises(SessionConfigurationError, match="SESSION_ARMOR_IDLE_TIMEOUT"):
            await Socket(http).done()

    with override_settings(SESSION_ARMOR_IDLE_TIMEOUT="30"):
        run(scenario)


def test_an_actor_is_named_when_an_impersonated_session_gets_none(people, audit) -> None:
    with recorded():
        http = signed_in("staff")
        assert http.get("/login-as/alice/").status_code == 200
        assert opens(http)
        audit()

        assert not opens(http, agent="Phone/2.0")

        (refused,) = audit()
        assert (refused["uid"], refused["actor"]) == (people["alice"], people["staff"])


def test_a_page_that_tries_again_and_again_is_one_event(audit) -> None:
    async def scenario() -> None:
        served = SessionSecurityWebSocketMiddleware(Echo())

        async def attempt(**how: Any) -> None:
            socket = Socket(http, **how)
            socket.task.cancel()
            await asyncio.wait({socket.task})
            await served(socket.scope, socket.incoming.get, socket.send)
            assert socket.sent == [CLOSED]

        for _ in range(3):
            await attempt(agent="Phone/2.0")
        (first,) = audit()
        for _ in range(3):
            await attempt(agent="Phone/2.0", address="198.51.100.9")
        (second,) = audit()
        assert (first["factors"], second["factors"]) == (["user_agent"], ["ip", "user_agent"])

        # Time goes by.
        for what in served._reported._known:
            served._reported._known[what] -= 601
        await attempt(agent="Phone/2.0")
        assert len(audit()) == 1

    with recorded():
        http = signed_in()
        audit()
        run(scenario)


# --- where a handshake comes from -------------------------------------------------------------

TRUSTED = ["https://app.example.org", "https://*.example.net", "http://127.0.0.1:3000"]
ORIGINS = [
    # The origin, how the site is reached, and whether the page may connect.
    ("http://testserver", {}, True),
    ("https://testserver", {"scheme": "wss"}, True),
    ("https://testserver", {}, False),
    ("http://testserver", {"scheme": "wss"}, False),
    ("http://testserver:8000", {}, False),
    ("http://testserver:8000", {"host": "testserver:8000"}, True),
    ("http://testserver", {"host": "testserver:8000"}, False),
    ("http://sub.testserver", {}, False),
    ("http://testserver.evil.example", {}, False),
    ("https://evil.example", {}, False),
    ("null", {}, False),
    ("", {}, False),
    ("testserver", {}, False),
    ("http://[::1", {}, False),
    ("https://app.example.org", {}, True),
    ("http://app.example.org", {}, False),
    ("https://app.example.org:8443", {}, False),
    ("https://a.example.net", {}, True),
    ("https://a.b.example.net", {}, True),
    ("http://a.example.net", {}, False),
    ("https://evilexample.net", {}, False),
    ("https://a.example.net.evil.example", {}, False),
    ("http://127.0.0.1:3000", {}, True),
    ("http://127.0.0.1:3001", {}, False),
    # A name of somebody else's that leads to this server.
    ("http://evil.example", {"host": "evil.example"}, False),
    ("http://testserver, http://evil.example", {}, False),
]


@pytest.mark.parametrize(("origin", "reached", "allowed"), ORIGINS)
def test_the_page_of_another_site_gets_none(
    people, audit, caplog, origin, reached, allowed
) -> None:
    http = signed_in()
    (began,) = audit()

    with override_settings(CSRF_TRUSTED_ORIGINS=TRUSTED):
        found = opens(http, headers=((b"origin", origin.encode()),), **reached)

    assert found is allowed
    said = [each.getMessage() for each in caplog.records if each.name == "session_armor.session"]
    if allowed:
        assert said == audit() == []
        return
    assert audit() == [
        {
            "event": "session.connection_refused",
            "reason": "foreign_origin",
            "connection": "websocket",
            "origin": origin,
            "uid": people["alice"],
            "sid": began["sid"],
            "ip_hash": began["ip_hash"],
        }
    ]
    (line,) = said
    assert line.startswith(f"SessionArmor refused a WebSocket to a page of {origin}. ")


@pytest.mark.parametrize(("origin", "reached", "allowed"), ORIGINS)
def test_the_rule_is_that_of_the_protection_of_forms(origin, reached, allowed) -> None:
    scheme = {"ws": "http", "wss": "https"}[reached.get("scheme", "ws")]
    scope = {
        "type": "http",
        "method": "POST",
        "scheme": scheme,
        "path": "/",
        "headers": [
            (b"host", reached.get("host", "testserver").encode()),
            (b"origin", origin.encode()),
        ],
    }
    with override_settings(CSRF_TRUSTED_ORIGINS=TRUSTED):
        verified = CsrfViewMiddleware(lambda _request: None)._origin_verified(
            ASGIRequest(scope, None)
        )

    assert verified is allowed


def test_the_origin_of_a_site_behind_a_proxy_is_the_one_that_django_knows() -> None:
    http = signed_in()
    how = {
        "host": "backend:8000",
        "headers": (
            (b"origin", b"https://www.example.com"),
            (b"x-forwarded-proto", b"https"),
            (b"x-forwarded-host", b"www.example.com"),
        ),
    }
    assert not opens(http, **how)
    with override_settings(
        ALLOWED_HOSTS=["www.example.com"],
        USE_X_FORWARDED_HOST=True,
        SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https"),
    ):
        assert opens(http, **how)


def test_the_log_says_what_the_site_is_taken_for(caplog) -> None:
    """A proxy that does not say how it was reached is the usual reason."""

    http = signed_in()
    with override_settings(ALLOWED_HOSTS=["backend"]):
        assert not opens(http, host="backend", headers=((b"origin", b"https://example.org"),))
        assert not opens(http, host="unknown", headers=((b"origin", b"https://example.org"),))

    said = [each.getMessage() for each in caplog.records if each.name == "session_armor.session"]
    assert said == [
        "SessionArmor refused a WebSocket to a page of https://example.org. For Django this "
        f"site is {taken_for}. If the page is yours, add its origin to CSRF_TRUSTED_ORIGINS, or "
        "have Django know what the browser asked your proxy for"
        for taken_for in ("http://backend", "one that ALLOWED_HOSTS does not have")
    ]


def test_an_origin_is_written_down_in_one_short_line(audit, caplog) -> None:
    http = signed_in()
    audit()

    assert not opens(http, headers=((b"origin", b"https://x\r\nAUDIT {}" + b"y" * 5_000),))

    (refused,) = audit()
    assert "\n" not in refused["origin"]
    assert len(refused["origin"]) <= 200


ELSEWHERE = ((b"origin", b"https://evil.example"),)


def test_the_event_about_another_site_says_who_was_using_the_session(people, audit) -> None:
    with recorded():
        http = signed_in("staff")
        http.get("/login-as/alice/")
        (own, borrowed) = [each["sid"] for each in audit() if "sid" in each][-2:]

        assert not opens(http, headers=ELSEWHERE)

        (refused,) = audit()
        assert (refused["uid"], refused["actor"]) == (people["alice"], people["staff"])
        assert refused["sid"] == borrowed != own


@pytest.mark.parametrize("trouble", ["altered", "no database"])
def test_another_site_is_refused_whatever_the_session_is_like(audit, monkeypatch, trouble) -> None:
    """The event does without what nobody can say."""

    http = signed_in()
    audit()
    if trouble == "altered":
        session = stored(http)
        session["_sa_started_at"] -= 5
        session.save()
    else:

        def fail(*_: object, **__: object) -> None:
            raise OperationalError("gone")

        monkeypatch.setattr(SessionSecurityMiddleware, "_validate_state", fail)

    assert not opens(http, headers=ELSEWHERE)

    (refused,) = audit()
    assert refused["reason"] == "foreign_origin"
    assert "sid" not in refused


def test_a_visitor_from_another_site_gets_none_either(audit, caplog) -> None:
    """Their session can hold something as well. There is no user to name in the log."""

    audit()

    assert not opens(browser(), headers=ELSEWHERE, allow_anonymous=True)

    assert len([each for each in caplog.records if each.name == "session_armor.session"]) == 1
    assert audit() == []


def test_a_program_that_is_no_browser_sends_no_origin() -> None:
    assert opens(signed_in())


# --- paths, users and sessions of other kinds -------------------------------------------------


class Exempting(SessionSecurityMiddleware):
    exempt_paths = ("/open/",)


EXEMPTING = [*MIDDLEWARE[:2], f"{__name__}.Exempting"]


@pytest.mark.parametrize("who", [browser, signed_in])
def test_an_exempt_path_is_open_to_anybody(audit, who) -> None:
    async def scenario() -> None:
        socket = await Socket(http, path="/open/ws/", agent="Phone/2.0").opened()
        assert not socket.evidence.trusted
        assert socket.evidence.reason == "exempt_path"
        assert _connections._open == {}
        socket.leave()
        await socket.done()

    with override_settings(MIDDLEWARE=EXEMPTING):
        http = who()
        audit()
        run(scenario)
        assert audit() == []
        # The pages of other sites are not anybody.
        assert not opens(http, path="/open/ws/", headers=((b"origin", b"https://evil.example"),))


def test_an_exempt_path_is_one_that_django_routes_on() -> None:
    with override_settings(MIDDLEWARE=EXEMPTING):
        assert opens(browser(), path="/mounted/open/ws/", scope={"root_path": "/mounted"})
        assert not opens(browser(), path="/mounted/open/ws/")


def test_who_is_in_the_scope_already_is_used(people) -> None:
    """The stack of Channels, or a middleware of the site, may have been there first."""

    async def scenario() -> None:
        alice, session = await elsewhere(lambda: (user(), stored(http)))
        socket = await Socket(browser(), scope={"user": alice, "session": session}).opened()
        assert socket.app.scope["user"] is alice
        assert socket.app.scope["session"] is session
        assert socket.evidence.subject_identifier == people["alice"]

        await elsewhere(browser(http).get, "/sign-out/")

        await socket.done()
        assert socket.sent[-1] == OVER

    http = signed_in()
    run(scenario)


@pytest.mark.parametrize(
    ("whose", "reason"),
    [(browser, "session_not_established"), (signed_in, "state_integrity_failure")],
)
def test_a_user_without_a_session_of_theirs_gets_none(audit, whose, reason) -> None:
    http, bob = whose(), user("bob")
    audit()

    assert not opens(http, scope={"user": bob})

    (refused,) = audit()
    assert (refused["reason"], refused["uid"]) == (reason, str(bob.pk))


def test_a_name_from_the_store_opens_nothing_and_is_reported(audit) -> None:
    async def scenario() -> None:
        socket = await Socket(thief, allow_anonymous=True).opened()
        assert socket.app.scope["user"] == AnonymousUser()
        # It can be used, as one without a key.
        assert socket.app.scope["session"].get("theme") is None
        socket.leave()
        await socket.done()

    with override_settings(SESSION_ENGINE="session_armor.adapters.django.backends.db"):
        signed_in()
        audit()
        thief = browser()
        thief.cookies["sessionid"] = Session.objects.get().session_key

        assert not opens(thief)
        assert [each["event"] for each in audit()] == ["session.store_leaked"]
        run(scenario)
        assert [each["event"] for each in audit()] == ["session.store_leaked"]


def test_a_handshake_that_is_no_request_is_refused() -> None:
    assert not opens(signed_in(), scope={"query_string": b"\xff"})


def test_a_subclass_that_serves_the_requests_judges_the_handshakes() -> None:
    http = signed_in()

    class NobodyIsWho(SessionSecurityMiddleware):
        def reload_user(self, request):
            return AnonymousUser()

    assert opens(http)
    assert not opens(http, middleware=NobodyIsWho)


# --- how it is set up -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "installed",
    [
        [],
        ["django.contrib.sessions.middleware.SessionMiddleware"],
        ["tests.lifecycle_urls.reading_middleware", "tests.no_such_module.Middleware"],
    ],
)
def test_the_requests_have_to_be_verified_too(installed) -> None:
    async def scenario() -> None:
        with pytest.raises(SessionConfigurationError, match="add SessionSecurityMiddleware"):
            await Socket(browser()).done()

    with override_settings(MIDDLEWARE=installed):
        run(scenario)
        assert not opens(browser(), middleware=SessionSecurityMiddleware)


@pytest.mark.parametrize("kind", ["http", "lifespan"])
def test_requests_are_served_by_django(kind) -> None:
    async def scenario() -> None:
        with pytest.raises(SessionConfigurationError, match="is for WebSockets"):
            await Socket(browser(), scope={"type": kind}).done()

    run(scenario)


@pytest.mark.parametrize(
    ("app", "options", "error"),
    [
        (None, {}, TypeError),
        (Echo(), {"allow_anonymous": "no"}, SessionConfigurationError),
        (Echo(), {"middleware": "tests.Watching"}, TypeError),
        (Echo(), {"middleware": Echo}, TypeError),
        (Echo(), {"middleware": SessionSecurityMiddleware(lambda _request: None)}, TypeError),
    ],
)
def test_wrong_options_are_refused(app, options, error) -> None:
    with pytest.raises(error):
        SessionSecurityWebSocketMiddleware(app, **options)


# --- while it is open -------------------------------------------------------------------------


@pytest.mark.parametrize("registry", [None, InMemorySessionRegistry, RECORDS])
@pytest.mark.parametrize("engine", STORES)
def test_a_websocket_closes_when_its_user_signs_out(people, audit, engine, registry) -> None:
    async def scenario() -> None:
        socket = await Socket(http).opened()

        await elsewhere(browser(http).get, "/sign-out/")

        await socket.done()
        assert socket.sent[-1] == OVER
        assert socket.heard == ["hello alice"]
        assert socket.app.log == [("websocket.disconnect", 3000)]
        assert not socket.evidence.trusted
        assert socket.evidence.reason == "session_ended"

    store = registry() if isinstance(registry, type) else registry
    with override_settings(SESSION_ENGINE=engine, SESSION_ARMOR_REGISTRY=store):
        http = signed_in()
        (began,) = audit()

        run(scenario)

        ended, closed = sorted(audit(), key=lambda event: event["event"], reverse=True)
        assert (ended["event"], ended["reason"]) == ("session.ended", "signed_out")
        assert closed == {
            "event": "session.connection_closed",
            "reason": "session_ended",
            "connection": "websocket",
            "uid": people["alice"],
            "sid": began["sid"],
            "ip_hash": began["ip_hash"],
        }


@pytest.mark.parametrize(
    ("act", "reason"),
    [
        (lambda: sessions.end_all_sessions(user()), "session_ended"),
        (lambda: signed_in().get("/end-others/"), "session_ended"),
        (lambda: signed_in().get("/change-password/"), "session_ended"),
        (lambda: signed_in("staff").get("/provider-ends/alice/"), "session_ended"),
    ],
    ids=["administrator", "other browser", "credential", "provider"],
)
def test_a_session_that_is_ended_from_elsewhere_takes_its_websockets_along(act, reason) -> None:
    async def scenario() -> None:
        socket = await Socket(http).opened()
        await elsewhere(act)
        await socket.done()
        assert socket.sent[-1] == OVER
        assert socket.evidence.reason == reason

    with override_settings(SESSION_ARMOR_REGISTRY=RECORDS):
        http = signed_in()
        run(scenario)


@pytest.mark.parametrize(
    ("happens", "reason"),
    [
        (deactivate, "unauthenticated"),
        (delete, "unauthenticated"),
        (set_password, "unauthenticated"),
        (change_address, "claim_drift"),
    ],
)
def test_a_websocket_closes_when_its_user_is_no_longer_the_same(happens, reason) -> None:
    async def scenario() -> None:
        socket = await Socket(http).opened()
        await elsewhere(happens)
        assert await elsewhere(sessions.recheck_connections, alice) == 1
        await socket.done()
        assert socket.sent[-1] == OVER
        assert socket.evidence.reason == reason

    http, alice = signed_in(), user()
    run(scenario)


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
def test_a_websocket_closes_when_nobody_uses_the_session(audit, engine) -> None:
    """Messages are no use of it. Requests are."""

    async def scenario() -> None:
        started = time.time()
        socket = await Socket(http).opened()
        while time.time() < started + 1.5:
            await asyncio.sleep(0.3)
            assert (await elsewhere(browser(http).get, "/me/")).json()["user"] == "alice"
            used = time.time()
        while not socket.task.done():
            socket.say("I am here")
            await asyncio.sleep(0.05)
        await socket.done()

        assert 0.9 < time.time() - used < 3
        assert len(socket.heard) > 10
        assert socket.sent[-1] == OVER
        assert socket.evidence.reason == "idle_timeout"

    with (
        override_settings(
            SESSION_ENGINE=engine,
            SESSION_ARMOR_IDLE_TIMEOUT=1,
            SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL=0,
        ),
        recorded(),
    ):
        http = signed_in()
        audit()
        run(scenario)

    (closed,) = audit()
    assert (closed["event"], closed["reason"]) == ("session.connection_closed", "idle_timeout")


def test_the_evidence_is_that_of_the_last_look(audit) -> None:
    async def scenario() -> None:
        socket = await Socket(http).opened()
        first = socket.evidence
        assert await elsewhere(sessions.recheck_connections, alice) == 1
        await until(lambda: socket.evidence.verified_at > first.verified_at)
        assert socket.evidence.trusted
        assert socket.evidence.last_activity_at == first.last_activity_at
        socket.say("still here")
        await until(lambda: len(socket.heard) == 2)
        socket.leave()
        await socket.done()

    http, alice = signed_in(), user()
    audit()
    run(scenario)
    assert audit() == []


def test_a_session_that_ends_during_the_handshake_is_not_missed() -> None:
    """Between the check and the moment the connection is known."""

    class Ending(SessionSecurityMiddleware):
        def _look_at(self, *given: Any) -> Any:
            found = super()._look_at(*given)
            sessions.end_all_sessions(alice)
            return found

    async def scenario() -> None:
        socket = Socket(http, middleware=Ending)
        await socket.done()
        assert socket.sent[-1] == OVER

    with recorded():
        http, alice = signed_in(), user()
        run(scenario)


def test_without_the_setting_a_websocket_stays_open(audit) -> None:
    async def scenario() -> None:
        socket = await Socket(http).opened()
        await elsewhere(browser(http).get, "/sign-out/")
        await asyncio.sleep(0.1)
        socket.say("news")
        await until(lambda: len(socket.heard) == 2)
        # As old as the handshake.
        assert socket.evidence.trusted
        socket.leave()
        await socket.done()

    with override_settings(SESSION_ARMOR_RECHECK_INTERVAL=None), recorded():
        http = signed_in()
        run(scenario)

    assert "session.connection_closed" not in [each["event"] for each in audit()]


def test_the_websockets_of_other_sessions_stay_open() -> None:
    async def scenario() -> None:
        first, second, third = [await Socket(each).opened() for each in (laptop, phone, bob)]
        await elsewhere(browser(laptop).get, "/sign-out/")
        await first.done()
        for socket in (second, third):
            socket.say("news")
            await until(lambda socket=socket: len(socket.heard) == 2)
            socket.leave()
            await socket.done()

    with recorded():
        laptop, phone, bob = signed_in(), signed_in(), signed_in("bob")
        run(scenario)


def test_a_session_with_a_new_key_ends_the_websockets_of_the_old_one() -> None:
    """Whoever knows the old key alone is out. The page can connect again."""

    async def scenario() -> None:
        socket = await Socket(http).opened()
        await elsewhere(browser(http).get, "/step-up-and-tell/")
        assert await elsewhere(sessions.recheck_connections, alice) == 1
        await socket.done()
        assert socket.sent[-1] == OVER
        socket = await Socket(http).opened()
        assert "otp" in dict(socket.evidence.authentication)
        socket.leave()
        await socket.done()

    with recorded():
        http, alice = signed_in(), user()
        run(scenario)


@pytest.mark.parametrize("registry", [None, RECORDS])
def test_the_websocket_of_an_impersonated_session_ends_with_the_impersonation(
    people, audit, registry
) -> None:
    async def scenario() -> None:
        socket = await Socket(http).opened()
        assert socket.heard == ["hello alice"]
        assert socket.evidence.impersonator == people["staff"]
        await elsewhere(browser(http).get, "/back/")
        await socket.done()

    with override_settings(SESSION_ARMOR_REGISTRY=registry):
        http = signed_in("staff")
        assert http.get("/login-as/alice/").status_code == 200
        audit()
        run(scenario)

    (closed,) = [each for each in audit() if each["event"] == "session.connection_closed"]
    assert (closed["uid"], closed["actor"]) == (people["alice"], people["staff"])


# --- the application --------------------------------------------------------------------------


def test_a_client_that_leaves_is_no_end_of_a_session(audit) -> None:
    async def scenario() -> None:
        socket = await Socket(http).opened()
        socket.leave()
        await socket.done()
        assert [each["type"] for each in socket.sent] == ["websocket.accept", "websocket.send"]
        assert socket.evidence.trusted

    http = signed_in()
    audit()
    run(scenario)
    assert audit() == []


class Refusing(Echo):
    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        self.scope = scope
        await send({"type": "websocket.close", "code": 4001})


class Leaving(Echo):
    async def go_on(self, receive: Any, send: Any) -> None:
        await send({"type": "websocket.close", "code": 1000})


@pytest.mark.parametrize(("kind", "code"), [(Refusing, 4001), (Leaving, 1000)])
def test_an_application_that_closes_a_websocket_is_no_end_of_a_session(audit, kind, code) -> None:
    async def scenario() -> None:
        socket = Socket(http, app=kind())
        await socket.done()
        assert socket.sent[-1] == {"type": "websocket.close", "code": code}
        assert socket.evidence.trusted

    http = signed_in()
    audit()
    run(scenario)
    assert audit() == []


class Failing(Echo):
    async def go_on(self, receive: Any, send: Any) -> None:
        await receive()
        raise ZeroDivisionError


def test_the_errors_of_an_application_are_its_own() -> None:
    async def scenario() -> None:
        for end in (lambda socket: socket.say("news"), end_session):
            socket = Socket(http, app=Failing())
            await until(lambda socket=socket: socket.sent)
            await asyncio.sleep(0.01)
            await elsewhere(end, socket)
            with pytest.raises(ZeroDivisionError):
                await socket.done()

    def end_session(_socket: Socket) -> None:
        sessions.end_all_sessions(alice)

    with recorded():
        http, alice = signed_in(), user()
        run(scenario)


class Busy(Echo):
    """Listens when it has finished what it is doing, as a consumer of Channels."""

    def __init__(self) -> None:
        super().__init__()
        self.work = asyncio.Event()

    async def go_on(self, receive: Any, send: Any) -> None:
        await send({"type": "websocket.send", "text": "hello"})
        await self.work.wait()
        for text in ("one", "two", "three"):
            await send({"type": "websocket.send", "text": text})
        self.log.append("worked")
        message = await receive()
        self.log.append((message["type"], message["code"]))
        await send({"type": "websocket.close", "code": 1000})


def test_an_application_can_finish_what_it_is_doing_and_clean_up() -> None:
    async def scenario() -> None:
        socket = await Socket(http, app=Busy()).opened()
        await elsewhere(sessions.end_all_sessions, alice)
        await until(lambda: socket.sent[-1] == OVER)

        socket.app.work.set()

        await socket.done()
        assert socket.app.log == ["worked", ("websocket.disconnect", 3000)]
        assert socket.sent[-1] == OVER
        assert socket.heard == ["hello"]

    with recorded():
        http, alice = signed_in(), user()
        run(scenario)


class Deaf(Echo):
    """Sends as fast as it can, and never listens."""

    async def go_on(self, receive: Any, send: Any) -> None:
        while True:
            self.log.append(len(self.log))
            await send({"type": "websocket.send", "text": "news"})
            await asyncio.sleep(0)


def test_an_application_that_does_not_listen_is_stopped_later(monkeypatch) -> None:
    monkeypatch.setattr(_live, "_LAST_MESSAGES", 0.3)

    async def scenario() -> None:
        socket = await Socket(http, app=Deaf()).opened()
        await elsewhere(sessions.end_all_sessions, alice)
        await until(lambda: socket.sent[-1] == OVER)
        started, sent = time.monotonic(), len(socket.app.log)

        await socket.done()

        assert 0.2 < time.monotonic() - started < 3
        # And has not kept the event loop busy until then.
        assert len(socket.app.log) - sent <= 31
        assert socket.sent[-1] == OVER

    with recorded():
        http, alice = signed_in(), user()
        run(scenario)


def test_an_audit_log_that_cannot_be_written_keeps_no_websocket_open(monkeypatch, caplog) -> None:
    def broken(*_given: object) -> None:
        raise OSError("disk full")

    async def scenario() -> None:
        socket = await Socket(http).opened()
        monkeypatch.setattr(SessionSecurityMiddleware, "_audit_closed", broken)
        await elsewhere(sessions.end_all_sessions, alice)
        await socket.done()
        assert socket.sent[-1] == OVER

    with recorded():
        http, alice = signed_in(), user()
        run(scenario)

    (said,) = [each for each in caplog.records if each.name == "session_armor.session"]
    assert said.getMessage() == "SessionArmor could not close a connection whose session is over"


# --- where the database is used ---------------------------------------------------------------


class Noting(SessionSecurityMiddleware):
    where: list[tuple[int, bool]] = []  # noqa: RUF012

    def reload_user(self, request):
        self.where.append((threading.get_ident(), connection.in_atomic_block))
        return super().reload_user(request)


@pytest.mark.django_db(transaction=False)
def test_a_handshake_in_a_test_case_sees_what_the_test_did() -> None:
    """In the test's own thread, and so in its transaction."""

    async def scenario() -> None:
        socket = await Socket(http, middleware=Noting).opened()
        socket.leave()
        await socket.done()

    Noting.where.clear()
    http = signed_in()
    async_to_sync(scenario)()

    assert Noting.where == [(threading.get_ident(), True)]


def test_a_handshake_closes_old_connections_and_none_in_a_transaction(monkeypatch) -> None:
    """Whoever waits for the handshake goes on with theirs."""

    ours = connections["default"]
    closed: list[bool] = []
    monkeypatch.setattr(ours, "close", lambda: closed.append(ours.in_atomic_block))
    # As Django sets it for CONN_MAX_AGE = 0, which means after each request.
    monkeypatch.setattr(ours, "close_at", 0.0)

    async def scenario() -> None:
        socket = await Socket(http).opened()
        socket.leave()
        await socket.done()

    http = signed_in()
    with transaction.atomic():
        async_to_sync(scenario)()
        assert closed == []
    async_to_sync(scenario)()
    assert closed == [False, False]


@pytest.mark.parametrize("registry", [None, RECORDS])
def test_a_handshake_asks_for_the_session_its_user_and_its_record(registry) -> None:
    def handshake(http: Client) -> int:
        with CaptureQueriesContext(connection) as queries:
            async_to_sync(attempt)(http)
        # MySQL is told how a new connection is to behave.
        asked = [each["sql"] for each in queries if not each["sql"].startswith("SET ")]
        assert all(each.startswith("SELECT ") for each in asked)
        return len(asked)

    async def attempt(http: Client) -> None:
        socket = Socket(http, allow_anonymous=True)
        await until(lambda: socket.heard or socket.task.done())
        socket.leave()
        await socket.done()

    with override_settings(SESSION_ARMOR_REGISTRY=registry, SESSION_ARMOR_RECHECK_INTERVAL=None):
        assert handshake(signed_in()) == (2 if registry is None else 3)
        assert handshake(browser()) == 0
