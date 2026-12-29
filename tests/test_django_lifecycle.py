"""What the audit log says about the sessions of a Django site."""

from __future__ import annotations

import copy
import json
import logging
import random
import time
from collections.abc import Callable, Iterator
from importlib import import_module

import pytest
from django.contrib.auth import get_user_model, logout
from django.contrib.auth.models import AnonymousUser
from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.db import connection, connections
from django.http import HttpResponse
from django.test import Client, RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext

from session_armor import verify_audit_log
from session_armor.adapters.django import AuditMiddleware, SessionSecurityMiddleware, sessions
from session_armor.adapters.django.registry.models import SessionEntry
from session_armor.adapters.django.registry.store import DatabaseSessionRegistry
from session_armor.registry import InMemorySessionRegistry

URLS = "tests.lifecycle_urls"
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
    "session_armor.adapters.django.AuditMiddleware",
]
EXEMPTING = [*MIDDLEWARE[:2], f"{URLS}.ExemptingMiddleware", MIDDLEWARE[3]]
COOKIES = "django.contrib.sessions.backends.signed_cookies"
DATABASE = "django.contrib.sessions.backends.db"
UA = "Laptop/1.0"

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def site() -> Iterator[None]:
    """Sessions are bound at login. Nothing is told of a logout: see ``receiver``."""

    user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)
    try:
        with override_settings(
            ROOT_URLCONF=URLS,
            MIDDLEWARE=MIDDLEWARE,
            SESSION_ARMOR_STATE_KEY="k" * 32,
            SESSION_ARMOR_REQUIRE_ESTABLISH=True,
        ):
            yield
    finally:
        user_logged_in.disconnect(SessionSecurityMiddleware.establish_on_login)


@pytest.fixture
def receiver() -> Iterator[None]:
    user_logged_out.connect(SessionSecurityMiddleware.forget_on_logout)
    try:
        yield
    finally:
        user_logged_out.disconnect(SessionSecurityMiddleware.forget_on_logout)


@pytest.fixture
def registry() -> Iterator[InMemorySessionRegistry]:
    store = InMemorySessionRegistry()
    with override_settings(SESSION_ARMOR_REGISTRY=store):
        yield store


@pytest.fixture
def people() -> dict[str, str]:
    """The identifier of each user."""

    create = get_user_model().objects.create_user
    return {name: str(create(name, f"{name}@example.com").pk) for name in ("alice", "bob", "staff")}


@pytest.fixture
def log(caplog: pytest.LogCaptureFixture) -> Iterator[Callable[[], list[dict]]]:
    """Every audit event since it was last called, those of requests included."""

    caplog.set_level(logging.DEBUG, "security.audit")

    def events() -> list[dict]:
        found = [
            json.loads(item.getMessage().split(" ", 1)[1])
            for item in caplog.records
            if item.name == "security.audit"
        ]
        caplog.clear()
        return found

    yield events


@pytest.fixture
def audit(log) -> Callable[[], list[dict]]:
    """The events of sessions since it was last called."""

    return lambda: [event for event in log() if event["event"].startswith("session.")]


def browser(**options: object) -> Client:
    return Client(HTTP_USER_AGENT=UA, REMOTE_ADDR="192.0.2.7", **options)


def told(events: list[dict]) -> list[tuple[str, str | None, str]]:
    return [(event["event"], event.get("reason"), event["uid"]) for event in events]


# --- how a session begins and ends ------------------------------------------------------------


@pytest.mark.parametrize("path", ["/sign-out/", "/drop/", "/empty/"])
@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
@pytest.mark.parametrize("recorded", [False, True])
def test_a_session_is_audited_when_it_begins_and_when_it_ends(
    people, audit, recorded: bool, engine: str, path: str
) -> None:
    store = InMemorySessionRegistry() if recorded else None
    with override_settings(SESSION_ENGINE=engine, SESSION_ARMOR_REGISTRY=store):
        http = browser()

        http.get("/sign-in/alice/")
        (began,) = audit()
        assert began.keys() == {"event", "uid", "sid", "ip_hash", "rid"}
        assert (began["event"], began["uid"]) == ("session.established", people["alice"])
        assert http.get("/me/").json()["session"][:16] == began["sid"]
        assert audit() == []

        http.get(path)

        (ended,) = audit()
        assert ended == {
            "event": "session.ended",
            "reason": "signed_out",
            "uid": people["alice"],
            "sid": began["sid"],
            "count": 1,
            "ip_hash": began["ip_hash"],
            "rid": ended["rid"],
        }
        assert ended["rid"] != began["rid"]
        assert http.get("/me/").json()["user"] is None
        assert audit() == [] and (store is None or store.records(people["alice"]) == ())


@pytest.mark.parametrize("recorded", [False, True])
def test_the_logout_receiver_reports_the_same_and_only_once(
    people, audit, receiver, recorded: bool
) -> None:
    store = InMemorySessionRegistry() if recorded else None
    with override_settings(SESSION_ARMOR_REGISTRY=store):
        http = browser()
        http.get("/sign-in/alice/")
        (began,) = audit()

        http.get("/sign-out/")

        (ended,) = audit()
        assert (ended["reason"], ended["sid"]) == ("signed_out", began["sid"])
        assert ended["ip_hash"] == began["ip_hash"]


def test_a_copied_cookie_ends_with_the_session_it_is_a_copy_of(people, registry, audit) -> None:
    with override_settings(SESSION_ENGINE=COOKIES):
        http, thief = browser(), browser()
        http.get("/sign-in/alice/")
        thief.cookies = copy.deepcopy(http.cookies)

        http.get("/drop/")

        assert thief.get("/me/").status_code == 302
        assert told(audit())[-1] == ("session.terminated", "session_ended", people["alice"])


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
@pytest.mark.parametrize("name", ["alice", "bob"])
def test_a_second_sign_in_replaces_the_session(
    people, registry, audit, engine: str, name: str
) -> None:
    """Django keeps the session when the same user signs in, and flushes it for
    another one."""

    with override_settings(SESSION_ENGINE=engine):
        http = browser()
        http.get("/sign-in/alice/")
        (first,) = audit()

        http.get(f"/sign-in/{name}/")

        ended, began = audit()
        assert (ended["event"], ended["reason"], ended["sid"]) == (
            "session.ended",
            "replaced",
            first["sid"],
        )
        assert (began["event"], began["uid"]) == ("session.established", people[name])
        records = [item for uid in people.values() for item in registry.records(uid)]
        assert [item.session_identifier[:16] for item in records] == [began["sid"]]


def test_one_sign_in_that_binds_the_session_twice_is_one_session(people, registry, audit) -> None:
    """The receiver binds it, and the view binds it again to say how the user
    signed in: the audit log has the session that the browser was given."""

    http = browser()

    http.get("/sign-in-twice/alice/")

    (event,) = audit()
    assert (event["event"], event["methods"]) == ("session.established", ["pwd"])
    assert http.get("/me/").json()["session"][:16] == event["sid"]
    assert len(registry.records(people["alice"])) == 1


@pytest.mark.parametrize("told_of_logouts", [False, True])
def test_a_session_that_never_left_the_server_never_was_one(
    people, registry, audit, told_of_logouts: bool, request
) -> None:
    if told_of_logouts:
        request.getfixturevalue("receiver")

    browser().get("/sign-in-and-out/alice/")

    assert audit() == [] and registry.records(people["alice"]) == ()


def test_a_sign_in_over_the_limit_is_refused_and_ends_nothing(people, registry, audit) -> None:
    with override_settings(
        SESSION_ARMOR_MAX_SESSIONS=1, SESSION_ARMOR_SESSION_LIMIT_ACTION="refuse"
    ):
        first, second = browser(), browser()
        assert first.get("/sign-in-within-limits/alice/").status_code == 200
        user_logged_in.disconnect(SessionSecurityMiddleware.establish_on_login)
        audit()

        assert second.get("/sign-in-within-limits/alice/").status_code == 409

        (event,) = audit()
        assert (event["event"], event["reason"], event["uid"]) == (
            "session.refused",
            "session_limit",
            people["alice"],
        )
        assert event["rid"] and event["ip_hash"]
        assert first.get("/me/").json()["user"] == "alice"


# --- a request that fails ---------------------------------------------------------------------


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
@pytest.mark.parametrize("path", ["/sign-in/alice/?then=crash", "/sign-in/alice/?then=fail"])
def test_a_sign_in_that_fails_leaves_no_session(
    people, registry, audit, engine: str, path: str
) -> None:
    """Django sends no cookie with an answer of 500 or above."""

    with override_settings(SESSION_ENGINE=engine):
        http = browser(raise_request_exception=False)

        assert http.get(path).status_code == 500

        assert audit() == [] and registry.records(people["alice"]) == ()
        assert http.get("/me/").json()["user"] is None


@pytest.mark.parametrize("told_of_logouts", [False, True])
@pytest.mark.parametrize("path", ["/sign-out/?then=crash", "/sign-out/?then=fail"])
def test_a_sign_out_that_fails_has_still_ended_the_session(
    people, registry, audit, path: str, told_of_logouts: bool, request
) -> None:
    if told_of_logouts:
        request.getfixturevalue("receiver")
    with override_settings(SESSION_ENGINE=COOKIES):
        http, thief = browser(raise_request_exception=False), browser()
        http.get("/sign-in/alice/")
        thief.cookies = copy.deepcopy(http.cookies)
        audit()

        assert http.get(path).status_code == 500

        assert told(audit()) == [("session.ended", "signed_out", people["alice"])]
        # Django takes the cookie of an empty session back, whatever the answer.
        assert http.get("/me/").json()["user"] is None
        assert thief.get("/me/").status_code == 302


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("told_of_logouts", [False, True])
@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
def test_a_sign_out_in_a_transaction_that_is_rolled_back_still_ends_it(
    people, audit, monkeypatch, engine: str, told_of_logouts: bool, request
) -> None:
    """With ``ATOMIC_REQUESTS`` the view takes back that the record was removed."""

    if told_of_logouts:
        request.getfixturevalue("receiver")
    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", True)
    with override_settings(SESSION_ENGINE=engine, SESSION_ARMOR_REGISTRY=DatabaseSessionRegistry()):
        http, thief = browser(raise_request_exception=False), browser()
        http.get("/sign-in/alice/")
        thief.cookies = copy.deepcopy(http.cookies)
        assert SessionEntry.objects.count() == 1
        audit()

        assert http.get("/sign-out/?then=crash").status_code == 500

        assert told(audit()) == [("session.ended", "signed_out", people["alice"])]
        assert SessionEntry.objects.count() == 0
        # Django's own session is back as well, and no longer lets anyone in.
        assert thief.get("/me/").status_code == 302


@pytest.fixture
def request_of_alice(people):
    request = RequestFactory(REMOTE_ADDR="192.0.2.7", HTTP_USER_AGENT=UA).get("/")
    request.user, request.session = get_user_model().objects.get(username="alice"), _Session()
    return request


class _Session(dict):
    session_key = None

    def cycle_key(self) -> None:
        self.session_key = object()

    def flush(self) -> None:
        self.clear()


def test_a_sign_in_whose_view_raises_through_the_middleware_leaves_no_session(
    people, registry, audit, request_of_alice
) -> None:
    """Django itself answers 500 for the view. A test, or another framework
    around this middleware, may see the exception."""

    request_of_alice.user, user = AnonymousUser(), request_of_alice.user

    def view(request):
        sessions.establish(request, user)
        raise RuntimeError("a fault in the view")

    with pytest.raises(RuntimeError):
        SessionSecurityMiddleware(view)(request_of_alice)

    assert audit() == [] and registry.records(people["alice"]) == ()


class SignsOutLate:
    """A layer of the application around SessionArmor's that ends the session."""

    def __init__(self, get_response) -> None:
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.path == "/me/":
            logout(request)
        return response


def test_a_sign_out_after_the_answer_is_audited_too(people, registry, audit, receiver) -> None:
    stack = [*MIDDLEWARE[:2], f"{__name__}.SignsOutLate", *MIDDLEWARE[2:]]
    with override_settings(MIDDLEWARE=stack):
        http = browser()
        http.get("/sign-in/alice/")
        http.get("/me/")

    assert told(audit()) == [
        ("session.established", None, people["alice"]),
        ("session.ended", "signed_out", people["alice"]),
    ]
    assert registry.records(people["alice"]) == ()


# --- what a transaction takes back ------------------------------------------------------------


@pytest.fixture
def two_browsers(people, audit, monkeypatch) -> Iterator[tuple[Client, Client, str, str]]:
    """Both signed in as alice, on a site whose views run in transactions; and
    what the audit log calls the two sessions."""

    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", True)
    with override_settings(SESSION_ARMOR_REGISTRY=DatabaseSessionRegistry()):
        first, second = (browser(raise_request_exception=False) for _ in range(2))
        first.get("/sign-in-from-provider/alice/")
        second.get("/sign-in-from-provider/alice/")
        began = [event["sid"] for event in audit()]
        yield first, second, began[0], began[1]


ENDING = {
    "/sign-in/alice/": "session_limit",
    "/end-one/": "ended_on_request",
    "/end-others/": "ended_on_request",
    "/change-password/": "credential_changed",
    "/provider-ends/alice/": "identity_provider",
    "/provider-ends-its-own/alice/": "identity_provider",
}


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("path", ENDING)
def test_a_session_that_another_request_ends_is_audited(two_browsers, audit, path: str) -> None:
    first, second, stalest, own = two_browsers
    http = second if path != "/sign-in/alice/" else browser()

    with override_settings(SESSION_ARMOR_MAX_SESSIONS=2):
        assert http.get(path).status_code == 200

    # All of the user's sessions go when their identity provider says so.
    gone = [stalest, own] if path.startswith("/provider-ends") else [stalest]
    (event,) = [event for event in audit() if event["event"] == "session.ended"]
    assert (event["reason"], event["count"]) == (ENDING[path], len(gone))
    assert sorted(event.get("sids") or [event["sid"]]) == sorted(gone)
    assert first.get("/me/").status_code == 302


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("then", ["crash", "undo"])
@pytest.mark.parametrize("path", ENDING)
def test_one_that_was_not_ended_after_all_is_not(two_browsers, audit, path: str, then: str) -> None:
    """The view fails, or takes back its work: so the session is still there,
    and the audit log must not say that it is over."""

    first, second, _, own = two_browsers
    http = second if path != "/sign-in/alice/" else browser(raise_request_exception=False)

    with override_settings(SESSION_ARMOR_MAX_SESSIONS=2):
        http.get(f"{path}?then={then}")

    assert audit() == [] and SessionEntry.objects.count() == 2
    assert first.get("/me/").json()["user"] == "alice"
    assert second.get("/me/").json()["session"][:16] == own


@pytest.mark.django_db(transaction=True)
def test_signing_out_everywhere_in_a_view_that_fails_ends_this_session_alone(
    two_browsers, audit
) -> None:
    """The browser has lost its session. The others are back with their records."""

    first, second, _, own = two_browsers

    assert second.get("/end-all/?then=crash").status_code == 500

    (event,) = audit()
    assert (event["event"], event["reason"], event["sid"]) == ("session.ended", "signed_out", own)
    assert second.get("/me/").json()["user"] is None
    assert first.get("/me/").json()["user"] == "alice"


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
def test_a_sign_in_that_the_view_took_back_is_no_session(people, audit, engine: str) -> None:
    """It answered as if the user were signed in, and the record is gone."""

    with override_settings(SESSION_ENGINE=engine, SESSION_ARMOR_REGISTRY=DatabaseSessionRegistry()):
        http = browser(raise_request_exception=False)

        http.get("/sign-in/alice/?then=undo")

        assert audit() == []
        refused = http.get("/me/")
        assert refused.status_code == 302 or refused.json()["user"] is None


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("then", ["crash", "undo"])
@pytest.mark.parametrize("path", ["/login-as/bob/", "/login-as-somebody-else/bob/"])
def test_a_switch_that_was_taken_back_does_not_bring_the_old_session_back(
    people, audit, monkeypatch, path: str, then: str
) -> None:
    """Its record is there again. The audit log has said where the session went."""

    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", True)
    with override_settings(
        SESSION_ENGINE=COOKIES, SESSION_ARMOR_REGISTRY=DatabaseSessionRegistry()
    ):
        http, twin = (browser(raise_request_exception=False) for _ in range(2))
        http.get("/sign-in/staff/")
        twin.cookies = copy.deepcopy(http.cookies)
        audit()

        http.get(f"{path}?then={then}")

        kinds = [event["event"].removeprefix("session.impersonation_") for event in audit()]
        assert kinds == (["started", "ended"] if path == "/login-as/bob/" else ["failed"])
        assert SessionEntry.objects.count() == 0
        assert twin.get("/me/").status_code == 302


def test_what_a_session_asks_of_the_database(people, receiver) -> None:
    """The settling looks for a record again, and removes it again, only if a
    transaction may have taken back what the registry was told."""

    def asked(path: str) -> list[str]:
        with CaptureQueriesContext(connections["default"]) as queries:
            http.get(path)
        mine = [query["sql"] for query in queries if "session_armor_session" in query["sql"]]
        return [sql.split()[0] for sql in mine]

    with override_settings(SESSION_ENGINE=COOKIES, SESSION_ARMOR_REGISTRY=NoTransactions()):
        http = browser()

        signing_in, visiting, signing_out = map(asked, ("/sign-in/alice/", "/me/", "/sign-out/"))

    # The user's other sessions, for the limit; then the new record.
    assert signing_in == ["SELECT", "SELECT", "INSERT"]
    assert visiting == ["SELECT"]
    assert signing_out == ["SELECT", "DELETE"]


class NoTransactions(DatabaseSessionRegistry):
    """As outside of a test, which itself runs in a transaction."""

    def after_commit(self, callback: Callable[[], None]) -> bool:
        return False


# --- impersonation ----------------------------------------------------------------------------


def test_the_events_of_an_impersonation_name_both_sessions(people, registry, audit) -> None:
    http = browser()
    http.get("/sign-in/staff/")
    (began,) = audit()

    http.get("/login-as/alice/")
    http.get("/back/")
    started, ended = audit()
    http.get("/sign-out/")

    (signed_out,) = audit()
    assert (started["event"], started["actor_sid"]) == (
        "session.impersonation_started",
        began["sid"],
    )
    assert (ended["event"], ended["sid"]) == ("session.impersonation_ended", started["sid"])
    # The actor's session came back under a new name.
    assert (signed_out["sid"], signed_out["uid"]) == (ended["actor_sid"], people["staff"])
    assert registry.records(people["staff"]) == ()


@pytest.mark.parametrize("told_of_logouts", [False, True])
@pytest.mark.parametrize("path", ["/sign-out/", "/drop/"])
def test_signing_out_of_an_impersonated_session_ends_the_impersonation(
    people, registry, audit, path: str, told_of_logouts: bool, request
) -> None:
    if told_of_logouts:
        request.getfixturevalue("receiver")
    http = browser()
    http.get("/sign-in/staff/")
    http.get("/login-as/alice/")
    started = audit()[-1]

    http.get(path)

    (event,) = audit()
    assert (event["event"], event["sid"], event["actor"], event["uid"]) == (
        "session.impersonation_ended",
        started["sid"],
        people["staff"],
        people["alice"],
    )
    assert registry.records(people["staff"]) == ()


def test_an_impersonated_session_that_loses_its_grant_is_over(people, registry, audit) -> None:
    """What is left of it verifies as nobody's session."""

    http = browser()
    http.get("/sign-in/staff/")
    http.get("/login-as/alice/")
    started = audit()[-1]

    http.get("/forget-the-actor/")

    (ended,) = audit()
    assert (ended["event"], ended["sid"]) == ("session.impersonation_ended", started["sid"])
    assert registry.records(people["staff"]) == ()
    assert http.get("/me/").status_code == 302


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
def test_a_switch_whose_answer_fails_ends_what_it_switched(
    people, registry, audit, engine: str
) -> None:
    """The browser keeps the cookie of the session as it was, whose record has moved."""

    with override_settings(SESSION_ENGINE=engine):
        http = browser()
        http.get("/sign-in/staff/")
        audit()

        assert http.get("/login-as/alice/?then=fail").status_code == 500

        started, ended = audit()
        assert (started["event"], ended["event"]) == (
            "session.impersonation_started",
            "session.impersonation_ended",
        )
        assert started["sid"] == ended["sid"] and registry.records(people["staff"]) == ()
        if engine == COOKIES:
            assert http.get("/me/").status_code == 302
        else:  # the sign-in inside the switch deleted that session
            assert http.get("/me/").json()["user"] is None


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
def test_a_return_whose_answer_fails_ends_the_actors_session(
    people, registry, audit, engine: str
) -> None:
    with override_settings(SESSION_ENGINE=engine):
        http = browser()
        http.get("/sign-in/staff/")
        http.get("/login-as/alice/")
        audit()

        assert http.get("/back/?then=fail").status_code == 500

        ended, over = audit()
        assert ended["event"] == "session.impersonation_ended"
        assert (over["event"], over["reason"], over["sid"]) == (
            "session.ended",
            "signed_out",
            ended["actor_sid"],
        )
        assert registry.records(people["staff"]) == ()


# --- first use --------------------------------------------------------------------------------


@pytest.fixture
def on_first_use() -> Iterator[None]:
    user_logged_in.disconnect(SessionSecurityMiddleware.establish_on_login)
    with override_settings(SESSION_ARMOR_REQUIRE_ESTABLISH=False):
        yield


def test_a_session_bound_on_first_use_says_so(people, audit, on_first_use) -> None:
    http = browser()
    http.get("/sign-in/alice/")
    assert audit() == []

    http.get("/me/")
    http.get("/me/")

    (event,) = audit()
    assert (event["event"], event["first_use"], event["uid"]) == (
        "session.established",
        True,
        people["alice"],
    )


@pytest.mark.parametrize("told_of_logouts", [False, True])
def test_a_session_whose_first_use_is_its_last(
    people, audit, on_first_use, told_of_logouts: bool, request
) -> None:
    """The browser had it before this request, so it was a session."""

    if told_of_logouts:
        request.getfixturevalue("receiver")
    http = browser()
    http.get("/sign-in/alice/")

    http.get("/sign-out/")

    began, ended = audit()
    assert (began["event"], began["first_use"]) == ("session.established", True)
    assert (ended["event"], ended["sid"]) == ("session.ended", began["sid"])


class Revoked(SessionSecurityMiddleware):
    def get_sessions_valid_after(self, user) -> float:
        return time.time() + 1


def test_a_session_that_is_refused_on_its_first_use_had_begun(people, audit, on_first_use) -> None:
    """The event that it ended names a session that the log has seen."""

    with override_settings(MIDDLEWARE=[*MIDDLEWARE[:2], f"{__name__}.Revoked", MIDDLEWARE[3]]):
        http = browser()
        http.get("/sign-in/alice/")

        assert http.get("/me/").status_code == 302

    began, ended = audit()
    assert (began["event"], began["first_use"]) == ("session.established", True)
    assert (ended["event"], ended["reason"]) == ("session.terminated", "session_revoked")
    assert began["sid"] == ended["sid"]


def test_a_session_bound_on_first_use_by_a_request_that_fails(people, audit, on_first_use) -> None:
    """Django stores nothing of that, so the next request binds the session anew:
    only that is in the audit log."""

    with override_settings(SESSION_ENGINE=COOKIES):
        http = browser(raise_request_exception=False)
        http.get("/sign-in/alice/")

        assert http.get("/back/").status_code == 500
        assert audit() == []
        http.get("/me/")

        assert told(audit()) == [("session.established", None, people["alice"])]


# --- where the middleware does not look -------------------------------------------------------


def test_on_an_exempt_path_only_the_receivers_tell(people, registry, audit, receiver) -> None:
    with override_settings(MIDDLEWARE=EXEMPTING):
        http = browser()

        http.get("/open/sign-in/alice/")
        (began,) = audit()
        assert (began["event"], began["uid"]) == ("session.established", people["alice"])

        http.get("/open/sign-out/")
        (ended,) = audit()
        assert (ended["reason"], ended["sid"]) == ("signed_out", began["sid"])

        http.get("/open/sign-in/alice/")
        audit()
        http.get("/open/drop/")
        # Nobody has said so, and the record waits for the idle timeout.
        assert audit() == [] and len(registry.records(people["alice"])) == 1


@pytest.mark.parametrize("engine", ["django.contrib.sessions", "session_armor.adapters.django"])
def test_an_exempt_path_does_not_read_the_session(engine: str) -> None:
    """Reading it would add ``Vary: Cookie``, and a cache could no longer share
    the answer. The request audit asks who made the request, and so reads it."""

    class Request:
        path_info = path = "/open/me/"
        session = import_module(f"{engine}.backends.db").SessionStore("k" * 32)
        reads: list[str] = []

        def __getattr__(self, name: str) -> object:
            if name == "user":
                self.reads.append(name)
            raise AttributeError(name)

    from tests.lifecycle_urls import ExemptingMiddleware

    request = Request()

    with CaptureQueriesContext(connection) as queries:
        response = ExemptingMiddleware(lambda _request: HttpResponse("ok"))(request)

    assert response.status_code == 200
    assert request.reads == [] and not request.session.accessed
    assert len(queries) == 0


def test_a_session_established_outside_the_middleware_is_audited_at_once(
    people, audit, request_of_alice
) -> None:
    sessions.establish(request_of_alice)

    (event,) = audit()
    assert (event["event"], event["uid"]) == ("session.established", people["alice"])


# --- hooks and layers -------------------------------------------------------------------------


class SignsOutItself(SessionSecurityMiddleware):
    def on_violation(self, request, reason: str):
        logout(request)
        return HttpResponse("Signed out.", status=401)


def test_a_hook_that_signs_the_user_out_adds_nothing_to_a_termination(
    people, registry, audit, receiver
) -> None:
    stack = [*MIDDLEWARE[:2], f"{__name__}.SignsOutItself", MIDDLEWARE[3]]
    with override_settings(MIDDLEWARE=stack):
        http = browser()
        http.get("/sign-in/alice/")
        (began,) = audit()

        assert http.get("/me/", HTTP_USER_AGENT="Thief/1.0").status_code == 401

        (event,) = audit()
        assert (event["event"], event["reason"], event["sid"]) == (
            "session.terminated",
            "fingerprint_mismatch",
            began["sid"],
        )
        assert registry.records(people["alice"]) == ()


@pytest.mark.parametrize("recorded", [False, True])
def test_two_middlewares_report_a_session_once(people, audit, recorded: bool) -> None:
    store = InMemorySessionRegistry() if recorded else None
    stack = [*MIDDLEWARE[:3], *MIDDLEWARE[2:]]
    with override_settings(MIDDLEWARE=stack, SESSION_ARMOR_REGISTRY=store):
        http = browser()
        http.get("/sign-in/alice/")
        http.get("/drop/")

    assert told(audit()) == [
        ("session.established", None, people["alice"]),
        ("session.ended", "signed_out", people["alice"]),
    ]


def test_a_registry_that_fails_costs_neither_the_answer_nor_the_event(
    people, audit, caplog
) -> None:
    class Down(InMemorySessionRegistry):
        def remove(self, subject: str, session_identifier: str) -> bool:
            raise ConnectionError("the registry is down")

    with override_settings(SESSION_ARMOR_REGISTRY=Down()):
        http = browser()
        http.get("/sign-in/alice/")
        audit()

        assert http.get("/drop/").status_code == 200

    assert "could not remove a session record" in caplog.text
    assert told(audit()) == [("session.ended", "signed_out", people["alice"])]


def test_a_sign_in_is_audited_also_when_nobody_can_say_whether_it_stands(
    people, audit, caplog
) -> None:
    class Uncertain(InMemorySessionRegistry):
        """In a transaction that never says that it committed, as in a test."""

        def after_commit(self, callback: Callable[[], None]) -> bool:
            return True

        def get(self, subject: str, session_identifier: str):
            raise ConnectionError("the registry is down")

    with override_settings(SESSION_ARMOR_REGISTRY=Uncertain()):
        browser().get("/sign-in/alice/")

    assert "could not look for a session record" in caplog.text
    assert told(audit()) == [("session.established", None, people["alice"])]


def test_settling_never_costs_the_answer(people, registry, caplog, monkeypatch) -> None:
    http = browser()
    http.get("/sign-in/alice/")

    def broken(*_arguments: object) -> None:
        raise ValueError("a fault of ours")

    monkeypatch.setattr(SessionSecurityMiddleware, "_close", broken)

    assert http.get("/drop/").status_code == 200
    assert "could not settle a request's sessions" in caplog.text


# --- which session made a request -------------------------------------------------------------


def test_a_request_event_names_its_session(people, log) -> None:
    http = browser()

    for path in ("/sign-in/alice/", "/me/", "/sign-in/alice/", "/sign-in/bob/", "/sign-out/"):
        http.get(path)

    events = log()
    requests = [event for event in events if event["event"] == "request.completed"]
    began = [event["sid"] for event in events if event["event"] == "session.established"]
    alice, bob = people["alice"], people["bob"]
    assert len(set(began)) == 3
    assert [(event["uid"], event["sid"]) for event in requests] == [
        (alice, began[0]),
        (alice, began[0]),
        (alice, began[1]),
        (bob, began[2]),
        # Written for the user the request arrived with, and for their session.
        (bob, began[2]),
    ]
    # What happened to a session, and the request that did it.
    for request, session in zip(
        (requests[0], requests[2], requests[2], requests[3], requests[3], requests[4]),
        (event for event in events if event["event"].startswith("session.")),
        strict=True,
    ):
        assert request["rid"] == session["rid"]


def test_a_request_event_of_an_exempt_path_names_the_session_it_carries(
    people, log, receiver
) -> None:
    with override_settings(MIDDLEWARE=EXEMPTING):
        http = browser()
        http.get("/sign-in/bob/")
        began = log()[-1]["sid"]
        http.get("/open/sign-out/")
        ended, event = log()
        assert ended["sid"] == event["sid"] == began and event["uid"] == people["bob"]

        http.get("/sign-in/alice/")
        began = log()[-1]["sid"]

        http.get("/open/me/")
        (event,) = log()
        assert (event["uid"], event["sid"]) == (people["alice"], began)

        # One whose state does not verify is not named: it could be any.
        session = http.session
        session["_sa_seen_at"] = 1.0
        session.save()
        http.get("/open/me/")
        (event,) = log()
        assert event["uid"] == people["alice"] and "sid" not in event


class NamesItsOwn(AuditMiddleware):
    def get_extra_fields(self, request, response):
        return {"sid": "my own"}


class NamesNone(AuditMiddleware):
    def get_user_identity(self, request):
        return {**super().get_user_identity(request), "sid": None}


@pytest.mark.parametrize("name, sid", [("NamesItsOwn", "my own"), ("NamesNone", None)])
def test_a_field_of_that_name_that_a_hook_writes_is_kept(people, log, name: str, sid) -> None:
    with override_settings(MIDDLEWARE=[*MIDDLEWARE[:3], f"{__name__}.{name}"]):
        http = browser()
        http.get("/sign-in/alice/")
        log()
        http.get("/me/")

    (event,) = log()
    assert event["sid"] == sid


def test_a_request_event_names_no_session_of_somebody_else(people, log, on_first_use) -> None:
    """A view signs another user in, and nothing binds that session yet."""

    http = browser()
    http.get("/sign-in/alice/")
    http.get("/me/")
    log()

    http.get("/sign-in/bob/")

    (event,) = [event for event in log() if event["event"] == "request.completed"]
    assert event["uid"] == people["bob"] and "sid" not in event


def test_a_termination_and_the_request_it_ended(people, log) -> None:
    """Where the request audit is the outer one, both have the same identifiers."""

    with override_settings(MIDDLEWARE=[*MIDDLEWARE[:2], MIDDLEWARE[3], MIDDLEWARE[2]]):
        http = browser()
        http.get("/sign-in/alice/")
        began = next(event for event in log() if event["event"] == "session.established")

        http.get("/me/", HTTP_USER_AGENT="Thief/1.0")

        terminated, request = log()
        assert terminated["event"] == "session.terminated"
        assert terminated["sid"] == request["sid"] == began["sid"]
        assert terminated["rid"] == request["rid"]


# --- the whole story --------------------------------------------------------------------------


def replay(events: list[dict], live: set[str], begun: set[str]) -> None:
    """Which sessions there are, from the audit log alone."""

    for event in events:
        kind, sid = event["event"], event.get("sid")
        if kind == "session.established":
            assert sid not in begun, "a session begins once"
            begun.add(sid)
            live.add(sid)
        elif kind == "session.impersonation_started":
            assert event["actor_sid"] in live and sid not in begun
            begun.add(sid)
            live.remove(event["actor_sid"])
            live.add(sid)
        elif kind in ("session.impersonation_ended", "session.impersonation_failed"):
            live.discard(sid)
            if "actor_sid" in event:
                assert event["actor_sid"] not in begun
                begun.add(event["actor_sid"])
                live.add(event["actor_sid"])
        elif kind == "session.ended":
            # An impersonation of the user that ends as well is counted, not
            # named: its own next request says which session it was.
            gone = set(event.get("sids") or [sid]) if event["count"] else set()
            assert gone <= live, "a session ends once"
            live -= gone
        elif kind == "session.terminated":
            live.discard(sid)


def has_cookie(http: Client) -> bool:
    cookie = http.cookies.get("sessionid")
    return cookie is not None and bool(cookie.value)


def cards(rng: random.Random, kinds: list[str]) -> Iterator[str]:
    """Each kind comes up as often as it is listed, in no particular order."""

    while True:
        deck = kinds[:]
        rng.shuffle(deck)
        yield from deck


ARRIVALS = [
    "/sign-in/someone/",
    "/sign-in/someone/",
    "/sign-in/someone/",
    "/sign-in-twice/someone/",
    "/sign-in-from-provider/someone/",
    "/sign-in-and-out/someone/",
]
VISITS = [
    "/me/",
    "/me/",
    "/sign-out/",
    "/drop/",
    "/empty/",
    "/login-as/alice/",
    "/login-as/alice/",
    "/login-as/bob/",
    "/login-as/bob/",
    "/login-as-somebody-else/alice/",
    "/forget-the-actor/",
    "/back/",
    "/end-one/",
    "/end-others/",
    "/end-all/",
    "/change-password/",
    "/provider-ends/someone/",
    "/provider-ends-its-own/someone/",
    "copy",
    "steal",
]
#: How a view ends once it has done that: mostly well.
THEN = ["", "", "", "", "", "", "?then=fail", "?then=crash", "?then=undo"]
#: Those that can answer: one of them always leaves a fault behind.
EVERY_VIEW = {path.split("/")[1] for path in ARRIVALS + VISITS if "/" in path} - {
    "login-as-somebody-else"
}
EVERY_EVENT = {
    "session.established",
    "session.refused",
    "session.ended",
    "session.terminated",
    "session.impersonation_started",
    "session.impersonation_ended",
    "session.impersonation_failed",
    "session.provider_signal",
}


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("told_of_logouts", [False, True])
@pytest.mark.parametrize("atomic", [False, True])
@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
def test_the_audit_log_alone_tells_which_sessions_there_are(
    people, audit, monkeypatch, engine: str, atomic: bool, told_of_logouts: bool, request
) -> None:
    if told_of_logouts:
        request.getfixturevalue("receiver")
    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", atomic)
    rng = random.Random(f"{engine} {atomic} {told_of_logouts}")
    names = list(people)
    arrivals, visits = cards(rng, ARRIVALS), cards(rng, VISITS)
    live: set[str] = set()
    begun: set[str] = set()
    seen: set[str] = set()
    answered: set[str] = set()
    with override_settings(
        SESSION_ENGINE=engine,
        SESSION_ARMOR_REGISTRY=DatabaseSessionRegistry(),
        SESSION_ARMOR_MAX_SESSIONS=3,
        SESSION_ARMOR_AUDIT_SIGNING_KEY="s" * 32,
    ):
        browsers = [browser(raise_request_exception=False) for _ in range(5)]
        impersonating = None
        for step in range(2_000):
            if step >= 200 and seen == EVERY_EVENT and answered == EVERY_VIEW:
                break
            signed_in = [http for http in browsers if has_cookie(http)]
            http = rng.choice(signed_in if signed_in and rng.random() < 0.8 else browsers)
            path = next(visits if http in signed_in and rng.random() < 0.9 else arrivals)
            path = path.replace("someone", rng.choice(names))
            if step == 0:
                # A provider's signal stands in the way of this for a while.
                path = "/sign-in-from-provider/alice/"
            if impersonating is not None and rng.random() < 0.6:
                http, path = impersonating, "/back/"
            impersonating = None
            if path == "copy":
                twin = browser(raise_request_exception=False)
                twin.cookies = copy.deepcopy(http.cookies)
                twin.get(rng.choice(["/sign-out/", "/drop/", "/me/"]))
            elif path == "steal":
                thief = browser(raise_request_exception=False)
                thief.cookies = copy.deepcopy(http.cookies)
                thief.get("/me/", HTTP_USER_AGENT="Thief/1.0")
            else:
                view, path = path, path + rng.choice(THEN if step else [""])
                if http.get(path).status_code == 200 and path == view:
                    answered.add(view.split("/")[1])
                    impersonating = http if view.startswith("/login-as/") else None

            events = audit()
            seen.update(event["event"] for event in events)
            replay(events, live, begun)
            # The other records are links of impersonations, kept beside them.
            stored = SessionEntry.objects.filter(subject__in=people.values())
            assert live == {entry.session_identifier[:16] for entry in stored}, path
        else:
            pytest.fail("the story never came to everything")
        for http in browsers:
            now = http.get("/me/")
            if now.status_code == 200 and now.json()["user"] is not None:
                assert now.json()["session"][:16] in live


def test_the_whole_story_is_sealed(people, registry, caplog) -> None:
    caplog.set_level(logging.DEBUG, "security.audit")
    with override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY="s" * 32):
        http = browser()
        for path in ("/sign-in/staff/", "/login-as/alice/", "/back/", "/sign-in/bob/", "/drop/"):
            http.get(path)

    lines = [item.getMessage() for item in caplog.records if item.name == "security.audit"]
    report = verify_audit_log(lines, "s" * 32, chains_start_at_one=True)
    assert report.ok and report.verified == len(lines) == 11
