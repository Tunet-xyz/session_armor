"""The session engines that store a hash in place of the session key."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import subprocess
import sys
from collections.abc import Callable, Iterator
from importlib import import_module
from io import StringIO

import django
import pytest
from asgiref.sync import async_to_sync, sync_to_async
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.contrib.auth.signals import user_logged_in
from django.contrib.sessions.backends.base import UpdateError
from django.contrib.sessions.exceptions import SuspiciousSession
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from django.utils.connection import ConnectionDoesNotExist

from session_armor.adapters.django import SessionSecurityMiddleware
from session_armor.adapters.django.backends import _names, stored_name
from session_armor.adapters.django.management.commands.hash_session_keys import Command
from session_armor.registry import InMemorySessionRegistry

DJANGO = "django.contrib.sessions.backends"
OURS = "session_armor.adapters.django.backends"
ENGINES = ["db", "cached_db", "cache"]
TABLES = ["db", "cached_db"]
URLS = "tests.lifecycle_urls"
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
    "session_armor.adapters.django.AuditMiddleware",
]
EXEMPTING = [*MIDDLEWARE[:2], f"{URLS}.ExemptingMiddleware", MIDDLEWARE[3]]
UA = "Laptop/1.0"
ADDRESS = "192.0.2.7"

pytestmark = pytest.mark.django_db
has_async = pytest.mark.skipif(
    django.VERSION < (5, 1), reason="this Django has no asynchronous session engines"
)


@pytest.fixture(autouse=True)
def site() -> Iterator[None]:
    cache.clear()
    user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)
    try:
        with override_settings(
            ROOT_URLCONF=URLS,
            MIDDLEWARE=MIDDLEWARE,
            SESSION_ENGINE=f"{OURS}.db",
            SESSION_ARMOR_STATE_KEY="k" * 32,
            SESSION_ARMOR_REQUIRE_ESTABLISH=True,
        ):
            yield
    finally:
        user_logged_in.disconnect(SessionSecurityMiddleware.establish_on_login)
        cache.clear()


@pytest.fixture
def people() -> dict[str, str]:
    """The identifier of each user."""

    create = get_user_model().objects.create_user
    return {name: str(create(name, f"{name}@example.com").pk) for name in ("alice", "bob", "staff")}


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Callable[[], list[dict]]:
    """The events about sessions since it was last called, with their level."""

    caplog.set_level(logging.INFO, "security.audit")

    def events() -> list[dict]:
        found = [
            {**json.loads(item.getMessage().split(" ", 1)[1]), "level": item.levelname}
            for item in caplog.records
            if item.name == "security.audit"
        ]
        caplog.clear()
        return [event for event in found if event["event"].startswith("session.")]

    return events


def store(name: str, *, of: str = OURS) -> type:
    return import_module(f"{of}.{name}").SessionStore


def browser() -> Client:
    return Client(HTTP_USER_AGENT=UA, REMOTE_ADDR=ADDRESS)


def with_cookie(value: str) -> Client:
    http = browser()
    http.cookies["sessionid"] = value
    return http


def key_of(http: Client) -> str:
    return http.cookies["sessionid"].value


def user_of(http: Client) -> str | None:
    """Who the site takes this browser's user for."""

    response = http.get("/me/")
    return response.json()["user"] if response.status_code == 200 else None


def rows() -> set[str]:
    return set(Session.objects.values_list("session_key", flat=True))


def everything_stored() -> str:
    """What somebody finds who reads the session table and the cache."""

    table = [
        (row.session_key, row.session_data, row.get_decoded()) for row in Session.objects.all()
    ]
    cached = [(key, cache._cache[key]) for key in cache._cache]
    return repr(table) + repr(cached)


# --- the stored name ---------------------------------------------------------------------------


def test_a_stored_name_is_a_hash_that_fits_djangos_column() -> None:
    key = "abcdefghijklmnopqrstuvwxyz012345"
    digest = hashlib.sha256(key.encode()).digest()

    name = stored_name(key)

    assert name == "sha256$" + base64.b32encode(digest)[:32].decode().lower()
    # Written out, because a change of it signs everybody out.
    assert name == "sha256$mu53cjc6qkh43jh2kp6nli666w6xmvhg"
    assert len(name) <= Session._meta.get_field("session_key").max_length
    assert re.fullmatch(r"sha256\$[a-z2-7]{32}", name)


def test_only_a_whole_stored_name_is_one() -> None:
    name = stored_name("k" * 32)

    assert _names.is_stored_name(name)
    for other in (None, b"", 1, "", "k" * 32, name.upper(), name[:-1], name + "a", name + "\n"):
        assert not _names.is_stored_name(other)


# --- a session's life --------------------------------------------------------------------------


@pytest.mark.parametrize("engine", ENGINES)
def test_nothing_on_the_server_has_the_key_of_a_session(people, engine: str) -> None:
    with (
        override_settings(SESSION_ENGINE=f"{OURS}.{engine}"),
        CaptureQueriesContext(connection) as queries,
    ):
        http = browser()
        http.get("/sign-in/alice/")
        key = key_of(http)
        assert user_of(http) == "alice"
        stored = everything_stored()
        assert key not in stored and stored_name(key) in stored

        http.get("/sign-out/")
        assert stored_name(key) not in everything_stored()
        assert user_of(with_cookie(key)) is None

    assert re.fullmatch(r"[a-z0-9]{32}", key)
    assert key not in repr(queries.captured_queries)


@pytest.mark.parametrize("engine", ENGINES)
def test_signing_in_gives_an_anonymous_session_a_new_name(people, engine: str) -> None:
    with override_settings(SESSION_ENGINE=f"{OURS}.{engine}"):
        http = browser()
        cart = http.session
        cart["cart"] = [1, 2]
        cart.save()
        http.cookies["sessionid"] = before = cart.session_key

        http.get("/sign-in/alice/")

        after = key_of(http)
        assert after != before and http.session["cart"] == [1, 2]
        stored = everything_stored()
        assert stored_name(after) in stored and stored_name(before) not in stored


@pytest.mark.parametrize("engine", ENGINES)
def test_an_engine_does_what_djangos_does(engine: str) -> None:
    seen, asked = [], []
    for source in (DJANGO, OURS):
        cache.clear()
        Session.objects.all().delete()
        new = store(engine, of=source)
        with CaptureQueriesContext(connection) as queries:
            first = new()
            first["n"] = 1
            first.save()
            key = first.session_key
            second = new(key)
            second["n"] += 1
            second.save()
            lost = new(key)
            lost["n"] = 0
            new().delete(key)
            with pytest.raises(UpdateError):
                lost.save()
            third = new(key)
            seen.append(
                (
                    second["n"],
                    dict(third.items()),
                    third.session_key,
                    bool(new().exists(key)),
                    new("short").session_key,
                    new(None).session_key,
                    new().delete(),
                    new().delete("nobodyhasthisone"),
                )
            )
        asked.append([query["sql"].split(" ", 1)[0] for query in queries.captured_queries])
        seen[-1] += (
            bool(new().exists("")),
            bool(new().exists(None)),
            new(None).load() if engine == "db" else {},
        )

    assert seen[0] == seen[1]
    assert seen[1][:3] == (2, {}, None)
    # Nor does it cost more.
    assert asked[0] == asked[1]


@pytest.mark.parametrize("engine", ENGINES)
def test_a_session_is_ended_by_its_key_or_by_its_stored_name(engine: str) -> None:
    new = store(engine)
    keys = []
    for _ in range(3):
        session = new()
        session["n"] = 1
        session.save()
        keys.append(session.session_key)
    assert all(new().exists(key) for key in keys)

    new(keys[0]).delete()
    new().delete(keys[1])
    # What a script has that goes through the stored sessions.
    new().delete(stored_name(keys[2]))

    assert not any(new().exists(key) for key in keys)
    assert "sha256$" not in everything_stored()


@pytest.mark.parametrize("engine", ENGINES)
def test_a_stored_name_is_no_key(engine: str) -> None:
    new = store(engine)
    session = new()
    session["n"] = 1
    session.save()
    name = stored_name(session.session_key)

    # Whoever asks whether a cookie's session exists must not hear "yes".
    assert not new().exists(name)
    # A script that goes through the rows would take every session for an empty
    # one, and end none, if this did not say so.
    for use in (
        lambda impostor: impostor.get("n"),
        lambda impostor: impostor.update({"n": 2}),
        lambda impostor: dict(impostor.items()),
        lambda impostor: impostor.delete(),
        lambda impostor: impostor.flush(),
        lambda impostor: impostor.cycle_key(),
    ):
        impostor = new(name)
        assert impostor.session_key is None and impostor.is_empty()
        with pytest.raises(SuspiciousSession, match=r"not its key.*SessionStore\(\)\.delete\(\)"):
            use(impostor)
    # Nor does it become this session when it gets a key of its own.
    impostor = new(name)
    impostor.create()
    impostor["n"] = 2
    impostor.save()
    assert impostor.session_key != name
    impostor.flush()
    assert new(session.session_key)["n"] == 1


@has_async
@pytest.mark.parametrize("engine", ENGINES)
def test_the_asynchronous_methods_do_the_same(engine: str) -> None:
    new = store(engine)

    async def life() -> tuple[str, str]:
        session = new()
        await session.aset("n", 1)
        await session.asave()
        key = session.session_key
        again = new(key)
        await again.aset("n", 1 + await again.aget("n"))
        await again.asave()
        assert await new(key).aget("n") == 2
        assert await new().aexists(key)
        assert not await new().aexists(stored_name(key))
        assert not await new().aexists(None)
        with pytest.raises(SuspiciousSession):
            await new(stored_name(key)).aget("n")
        with pytest.raises(SuspiciousSession):
            await new(stored_name(key)).aflush()

        cycled = new(key)
        await cycled.aget("n")
        await cycled.acycle_key()
        assert await new(key).aget("n") is None
        assert await new(cycled.session_key).aget("n") == 2

        lost = new(cycled.session_key)
        await lost.aset("n", 0)
        await new().adelete(stored_name(cycled.session_key))
        with pytest.raises(UpdateError):
            await lost.asave()

        last = new()
        await last.asave()
        gone = last.session_key
        await last.aflush()
        await new().adelete()
        assert not await new().aexists(gone)
        return key, cycled.session_key

    with CaptureQueriesContext(connection) as queries:
        keys = async_to_sync(life)()

    assert "sha256$" not in everything_stored()
    assert not any(key in repr(queries.captured_queries) for key in keys)


@pytest.mark.parametrize("engine", TABLES)
def test_rows_can_be_read_as_djangos_can(people, engine: str) -> None:
    """The recipe that ends the sessions of a user, from many a project."""

    with override_settings(SESSION_ENGINE=f"{OURS}.{engine}"):
        alice, bob = browser(), browser()
        alice.get("/sign-in/alice/")
        bob.get("/sign-in/bob/")

        for row in Session.objects.all():
            if row.get_decoded()["_auth_user_id"] == people["alice"]:
                store(engine)().delete(row.session_key)

        assert user_of(alice) is None and user_of(bob) == "bob"


def test_expired_sessions_are_refused_and_cleared() -> None:
    new = store("db")
    session = new()
    session["n"] = 1
    session.save()
    Session.objects.update(expire_date=timezone.now())

    assert dict(new(session.session_key).items()) == {}
    call_command("clearsessions")
    assert rows() == set()


def test_an_engine_can_be_extended_like_djangos() -> None:
    class SessionStore(store("db")):
        def create_model_instance(self, data):
            row = super().create_model_instance(data)
            row.expire_date = row.expire_date.replace(year=2999)
            return row

    session = SessionStore()
    session["n"] = 1
    session.save()

    row = Session.objects.get()
    assert row.session_key == stored_name(session.session_key)
    assert row.expire_date.year == 2999
    assert SessionStore(session.session_key)["n"] == 1


# --- sessions from before the engine was changed -----------------------------------------------

ACCEPTED = {"SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS": True}


def key_from_before(name: str, engine: str) -> str:
    """The cookie of somebody who signed in while the site used Django's engine."""

    with override_settings(SESSION_ENGINE=f"{DJANGO}.{engine}"):
        http = browser()
        http.get(f"/sign-in/{name}/")
        return key_of(http)


def hash_session_keys() -> str:
    # By its class, because the tests run without the app that it comes with.
    out = StringIO()
    call_command(Command(), stdout=out)
    return out.getvalue()


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize("accept", [None, False, "yes", True])
def test_sessions_from_before_are_over_unless_they_are_accepted(
    people, engine: str, accept: object
) -> None:
    key = key_from_before("alice", engine)
    found = {} if accept is None else {"SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS": accept}

    with override_settings(SESSION_ENGINE=f"{OURS}.{engine}", **found):
        # A cache cannot be converted, so there is no such setting for it.
        expected = "alice" if accept is True and engine in TABLES else None
        assert user_of(with_cookie(key)) == expected


@pytest.mark.parametrize("engine", TABLES)
def test_an_accepted_session_keeps_its_row_and_a_new_one_has_no_key(people, engine: str) -> None:
    key = key_from_before("alice", engine)
    with override_settings(SESSION_ENGINE=f"{OURS}.{engine}", **ACCEPTED):
        alice, bob = with_cookie(key), browser()
        assert user_of(alice) == "alice"
        bob.get("/sign-in/bob/")

        assert rows() == {key, stored_name(key_of(bob))}
        assert user_of(alice) == "alice" and user_of(bob) == "bob"

        # A login or a logout ends the row that has the key.
        alice.get("/sign-in/alice/")
        assert key_of(alice) != key
        assert rows() == {stored_name(key_of(alice)), stored_name(key_of(bob))}
        assert key not in everything_stored()


@pytest.mark.parametrize("engine", TABLES)
def test_servers_with_either_engine_can_serve_the_same_session(engine: str) -> None:
    """While a new version is being rolled out."""

    old, new = store(engine, of=DJANGO), store(engine)
    with override_settings(**ACCEPTED):
        for last in (old, new):
            session = old()
            session["n"] = 1
            session.save()
            key = session.session_key
            for server in (new, old, new, new, old, old, new):
                served = server(key)
                served["n"] += 1
                served.save()
                assert old(key)["n"] == new(key)["n"] == served["n"]
            assert served["n"] == 8

            last(key).flush()
            assert not old().exists(key) and not new().exists(key)
            assert dict(old(key).items()) == dict(new(key).items()) == {}


@pytest.mark.parametrize("engine", TABLES)
def test_the_command_leaves_no_key_and_ends_no_session(people, engine: str) -> None:
    before = {name: key_from_before(name, engine) for name in ("alice", "bob")}
    with override_settings(SESSION_ENGINE=f"{OURS}.{engine}"):
        staff = browser()
        staff.get("/sign-in/staff/")
        kept = {row.session_data: row.expire_date for row in Session.objects.all()}
        assert all(key in everything_stored() for key in before.values())

        assert hash_session_keys() == "Hashed the keys of 2 session(s).\n"

        assert {row.session_data: row.expire_date for row in Session.objects.all()} == kept
        assert rows() == {stored_name(key) for key in (*before.values(), key_of(staff))}
        assert not any(key in everything_stored() for key in before.values())
        # The setting is not needed any more.
        assert user_of(staff) == "staff"
        for name, key in before.items():
            assert user_of(with_cookie(key)) == name
        assert hash_session_keys() == "Hashed the keys of 0 session(s).\n"


def test_the_app_has_the_command() -> None:
    code = f"""
from django.conf import settings
settings.configure(
    SESSION_ENGINE="{OURS}.db",
    DATABASES={{"default": {{"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}}},
    INSTALLED_APPS=["django.contrib.sessions", "session_armor.adapters.django"],
)
import django
django.setup()
from django.core.management import call_command
call_command("migrate", verbosity=0)
call_command("hash_session_keys")
"""
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=120, check=False
    )

    assert result.stdout == "Hashed the keys of 0 session(s).\n", result.stderr


def test_the_command_goes_through_the_table_in_batches() -> None:
    keys = []
    for n in range(7):
        session = store("db", of=DJANGO)()
        session["n"] = n
        session.save()
        keys.append(session.session_key)
    with CaptureQueriesContext(connection) as queries:
        assert store("db").hash_plain_keys(batch_size=3) == 7

    assert rows() == {stored_name(key) for key in keys}
    assert [store("db")(key)["n"] for key in keys] == list(range(7))
    transactions = [query for query in queries.captured_queries if "SAVEPOINT" in query["sql"]]
    assert len(transactions) == 6  # begin and end of three


class SessionsElsewhere:
    """A database router, for a site that keeps its sessions in another database."""

    def db_for_write(self, model: type, **hints: object) -> str | None:
        return "sessions" if model is Session else None


@override_settings(DATABASE_ROUTERS=[SessionsElsewhere()])
def test_the_command_converts_the_database_that_has_the_sessions() -> None:
    with pytest.raises(ConnectionDoesNotExist, match="sessions"):
        store("db").hash_plain_keys()


def test_a_row_that_a_backup_brought_back_is_dropped() -> None:
    session = store("db", of=DJANGO)()
    session["n"] = 1
    session.save()
    [old] = Session.objects.all()
    store("db").hash_plain_keys()
    current = store("db")(session.session_key)
    current["n"] = 2
    current.save()
    old.save(force_insert=True)

    assert store("db").hash_plain_keys() == 0

    assert rows() == {stored_name(session.session_key)}
    assert store("db")(session.session_key)["n"] == 2


@pytest.mark.parametrize("engine", [f"{OURS}.cache", f"{DJANGO}.db", f"{DJANGO}.signed_cookies"])
def test_the_command_says_when_it_has_nothing_to_do(engine: str) -> None:
    session = store("db", of=DJANGO)()
    session.save()

    with override_settings(SESSION_ENGINE=engine):
        with pytest.raises(CommandError, match=re.escape(engine)):
            hash_session_keys()

    assert rows() == {session.session_key}


@pytest.mark.parametrize("engine", TABLES)
def test_a_request_is_not_lost_when_the_command_renames_its_row(engine: str) -> None:
    session = store(engine, of=DJANGO)()
    session["n"] = 1
    session.save()
    key, new = session.session_key, store(engine)
    with override_settings(**ACCEPTED):
        request = new(key)
        request["n"] += 1
        new.hash_plain_keys()
        request.save()
        request["n"] += 1
        request.save()

        assert rows() == {stored_name(key)}
        assert new(key)["n"] == 3
        assert key not in everything_stored()

        # Only that is forgiven: a session that was ended stays so.
        new().delete(key)
        with pytest.raises(UpdateError):
            request.save()
        assert rows() == set()


@pytest.mark.parametrize("engine", TABLES)
def test_a_session_that_was_ended_meanwhile_stays_ended(engine: str) -> None:
    session = store(engine, of=DJANGO)()
    session["n"] = 1
    session.save()
    key, new = session.session_key, store(engine)
    with override_settings(**ACCEPTED):
        request = new(key)
        request["n"] += 1
        store(engine, of=DJANGO)().delete(key)
        with pytest.raises(UpdateError):
            request.save()
    assert key not in everything_stored() and rows() == set()


@has_async
@pytest.mark.parametrize("engine", TABLES)
def test_the_asynchronous_methods_accept_sessions_from_before(engine: str) -> None:
    keys = []
    for _ in range(2):
        session = store(engine, of=DJANGO)()
        session["n"] = 1
        session.save()
        keys.append(session.session_key)
    new = store(engine)

    async def life() -> None:
        first, second = [new(key) for key in keys]
        await first.aset("n", 1 + await first.aget("n"))
        await first.asave()
        assert await new().aexists(keys[0])
        await second.aset("n", 1 + await second.aget("n"))
        await sync_to_async(new.hash_plain_keys)()
        await second.asave()
        assert await new(keys[1]).aget("n") == 2
        await new().adelete(keys[1])
        with pytest.raises(UpdateError):
            await second.asave()

    with override_settings(**ACCEPTED):
        async_to_sync(life)()

    assert rows() == {stored_name(keys[0])}


@pytest.mark.parametrize("odd", ["SHA256$", "\uff53ha256$", "sha256\uff04", "sha256"])
def test_no_spelling_of_a_stored_name_is_accepted_as_a_key(odd: str, monkeypatch) -> None:
    """Databases can take "A" for "a", and more: that must not let a stored name in."""

    new = store("db")
    session = new()
    session["n"] = 1
    session.save()
    [row] = Session.objects.all()
    spelled = odd + stored_name(session.session_key)[len("sha256$") :]
    with override_settings(**ACCEPTED):
        with CaptureQueriesContext(connection) as queries:
            assert dict(new(spelled).items()) == {}
            assert not new().exists(spelled)
            new().delete(spelled)
        # Asked about it, such a database would have said yes, and deleted it.
        # (None takes the last one for a stored name: it could be a key.)
        assert (spelled in repr([query["sql"] for query in queries])) == (odd == "sha256")
        assert rows() == {row.session_key}
        # A database that takes any two names for equal.
        monkeypatch.setattr(new, "_live", lambda self, names: [row] if names else [])
        assert dict(new(spelled).items()) == {}
        assert new(session.session_key)["n"] == 1


@pytest.mark.parametrize("broken", [False, True])
def test_the_command_takes_the_keys_out_of_the_cache(monkeypatch, caplog, broken: bool) -> None:
    session = store("cached_db", of=DJANGO)()
    session["n"] = 1
    session.save()
    assert session.session_key in " ".join(cache._cache)
    if broken:

        def refuse(*_args: object, **_options: object) -> None:
            raise ConnectionError("the cache is down")

        monkeypatch.setattr(type(cache._connections[cache._alias]), "delete_many", refuse)

    assert store("cached_db").hash_plain_keys() == 1

    assert rows() == {stored_name(session.session_key)}
    assert (session.session_key in " ".join(cache._cache)) == broken
    said = [record.getMessage() for record in caplog.records if record.name.startswith("session_")]
    assert said == ["SessionArmor could not delete session keys from the cache"] * broken


# --- when somebody sends a stored name ---------------------------------------------------------


@pytest.mark.parametrize("engine", ENGINES)
def test_the_audit_log_says_that_the_store_leaked(people, audit, engine: str) -> None:
    with override_settings(SESSION_ENGINE=f"{OURS}.{engine}"):
        alice = browser()
        alice.get("/sign-in/alice/")
        [began] = audit()
        thief = Client(REMOTE_ADDR="203.0.113.9")
        thief.cookies["sessionid"] = stored_name(key_of(alice))

        response = thief.get("/me/")

        assert response.json()["user"] is None
        assert thief.cookies["sessionid"].value == ""
        [event] = audit()
        assert event == {
            "event": "session.store_leaked",
            "uid": people["alice"],
            "sid": began["sid"],
            "ip_hash": event["ip_hash"],
            "rid": event["rid"],
            "level": "CRITICAL",
        }
        assert event["ip_hash"] != began["ip_hash"]
        # It is over for the thief, and only for them.
        thief.get("/me/")
        assert audit() == []
        assert user_of(alice) == "alice"


@pytest.mark.parametrize("engine", TABLES)
def test_the_name_of_an_expired_session_says_so_too(people, audit, engine: str) -> None:
    """It comes from a backup, say, and the row is still there."""

    with override_settings(SESSION_ENGINE=f"{OURS}.{engine}"):
        alice = browser()
        alice.get("/sign-in/alice/")
        [began] = audit()
        Session.objects.update(expire_date=timezone.now())
        cache.clear()

        assert user_of(with_cookie(stored_name(key_of(alice)))) is None

        [event] = audit()
        assert event["event"] == "session.store_leaked"
        assert (event["uid"], event["sid"]) == (began["uid"], began["sid"])


def test_nothing_is_said_about_a_name_that_no_session_has(people, audit) -> None:
    alice = browser()
    alice.get("/sign-in/alice/")
    key = key_of(alice)
    alice.get("/sign-out/")
    audit()

    for value in (stored_name(key), stored_name("a guess"), "sha256$", "sha256$" + "0" * 32, key):
        with CaptureQueriesContext(connection) as queries:
            assert user_of(with_cookie(value)) is None
        assert len(queries) <= 1
    assert audit() == []


@pytest.mark.parametrize("path", ["/me/", "/sign-in/bob/", "/sign-out/"])
@pytest.mark.parametrize("prefix", ["", "/open"])
def test_a_stored_name_is_noticed_whatever_the_request_does(
    people, audit, prefix: str, path: str
) -> None:
    alice = browser()
    alice.get("/sign-in/alice/")
    audit()

    with override_settings(MIDDLEWARE=EXEMPTING if prefix else MIDDLEWARE):
        http = with_cookie(stored_name(key_of(alice)))
        assert http.get(prefix + path).status_code == 200
        assert user_of(http) == ("bob" if "bob" in path else None)

        leaks = [event for event in audit() if event["event"] == "session.store_leaked"]
        assert [event["uid"] for event in leaks] == [people["alice"]]
        assert user_of(alice) == "alice"


@pytest.mark.parametrize("path", ["/sign-in/bob/", "/sign-out/"])
@pytest.mark.parametrize("installed", [False, True])
def test_when_the_middleware_cannot_record_it_the_request_is_refused(
    people, audit, caplog, installed: bool, path: str
) -> None:
    """It is not there, or another one read the session before it."""

    alice = browser()
    alice.get("/sign-in/alice/")
    audit()
    http = with_cookie(stored_name(key_of(alice)))
    others = [f"{URLS}.reading_middleware", MIDDLEWARE[2]] if installed else []

    with override_settings(MIDDLEWARE=[*MIDDLEWARE[:2], *others, MIDDLEWARE[3]]):
        response = http.get(path)

    assert response.status_code == 400
    assert http.cookies["sessionid"].value == ""
    assert "django.security.SuspiciousSession" in {record.name for record in caplog.records}
    assert audit() == []
    assert user_of(alice) == "alice"


def test_the_event_names_an_impersonated_session_as_its_other_events_do(people, audit) -> None:
    staff = browser()
    staff.get("/sign-in/staff/")
    staff.get("/login-as/alice/")
    [*_, began] = audit()
    assert began["event"] == "session.impersonation_started"

    with_cookie(stored_name(key_of(staff))).get("/me/")

    [event] = audit()
    assert (event["uid"], event["sid"]) == (people["alice"], began["sid"])


@pytest.mark.parametrize("recorded", [False, True])
def test_the_event_goes_on_without_what_it_cannot_know(people, audit, recorded: bool) -> None:
    registry = InMemorySessionRegistry() if recorded else None
    with override_settings(SESSION_ARMOR_REGISTRY=registry):
        nobody = browser().session
        nobody["cart"] = [1]
        nobody.save()
        alice = browser()
        alice.get("/sign-in/alice/")
        gone = get_user_model().objects.get(pk=people["alice"])
        audit()

        with_cookie(stored_name(nobody.session_key)).get("/me/")
        [event] = audit()
        assert (event["uid"], event["sid"]) == (None, None)

        changed = store("db")(key_of(alice))
        changed["_sa_nonce"] = 5
        changed.save()
        with_cookie(stored_name(key_of(alice))).get("/me/")
        [event] = audit()
        assert (event["uid"], event["sid"]) == (people["alice"], None)

        gone.delete()
        with_cookie(stored_name(key_of(alice))).get("/me/")
        [event] = audit()
        assert (event["uid"], event["sid"]) == (None, None)


def test_the_event_is_written_when_the_request_breaks_off(people, audit, rf) -> None:
    alice = browser()
    alice.get("/sign-in/alice/")
    audit()

    def break_off(_request: object) -> None:
        raise KeyboardInterrupt

    request = rf.get("/me/")
    request.session, request.user = store("db")(stored_name(key_of(alice))), AnonymousUser()
    with pytest.raises(KeyboardInterrupt):
        SessionSecurityMiddleware(break_off)(request)

    [event] = audit()
    assert (event["event"], event["uid"]) == ("session.store_leaked", people["alice"])


def test_a_request_is_answered_when_the_name_cannot_be_looked_up(
    people, audit, caplog, monkeypatch
) -> None:
    alice = browser()
    alice.get("/sign-in/alice/")
    audit()

    def refuse(*_args: object) -> None:
        raise ConnectionError("the database is down")

    monkeypatch.setattr(store("db"), "stored_under", refuse)
    assert with_cookie(stored_name(key_of(alice))).get("/me/").status_code == 200

    assert "could not look up a stored session name" in caplog.text
    assert audit() == []
