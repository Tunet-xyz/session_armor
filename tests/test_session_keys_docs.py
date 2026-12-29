"""docs/session-keys.md: its tables, its code and what it says, against the engines."""

from __future__ import annotations

import json
import logging
import logging.config
import re
from collections.abc import Callable
from importlib import import_module
from io import StringIO
from pathlib import Path

import django
import pytest
from django.contrib.sessions.exceptions import SuspiciousSession
from django.contrib.sessions.models import Session
from django.core import mail
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext

from session_armor.adapters.django.backends import stored_name
from session_armor.adapters.django.management.commands.hash_session_keys import Command

from .test_session_engines import (
    ACCEPTED,
    DJANGO,
    OURS,
    audit,
    browser,
    everything_stored,
    key_from_before,
    key_of,
    people,
    rows,
    site,
    store,
    user_of,
    with_cookie,
)

__all__ = ["audit", "people", "site"]  # fixtures

GUIDE = (Path(__file__).resolve().parents[1] / "docs" / "session-keys.md").read_text("utf-8")
DELETE_OLD, FIND_ROW, LOGGING = re.findall(r"```python\n(.*?)```", GUIDE, re.DOTALL)
CELL = re.compile(r"`([^`]+)`")

pytestmark = pytest.mark.django_db


def table(heading: str) -> list[list[str]]:
    section = GUIDE.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]
    found = [text for text in section.splitlines() if text.startswith("|")]
    return [[cell.strip() for cell in row.strip("|").split(" | ")] for row in found[2:]]


def test_each_engine_of_djangos_has_the_one_that_is_named() -> None:
    found = {}
    for theirs, ours in table("Turn it on"):
        before, after = (import_module(CELL.findall(cell)[0]) for cell in (theirs, ours))
        found[before.__name__.rpartition(".")[2]] = after.__name__.rpartition(".")[2]
        if not before.__name__.endswith(".file"):
            assert issubclass(after.SessionStore, before.SessionStore)

    assert found == {"db": "db", "cached_db": "cached_db", "cache": "cache", "file": "db"}


@pytest.mark.parametrize("bound", [True, False])
def test_what_the_binding_does_about_a_key_from_djangos_table(people, bound: bool) -> None:
    """The guide says what it is worth: the user's address, unless that is turned off."""

    with override_settings(SESSION_ENGINE=f"{DJANGO}.db", SESSION_ARMOR_BIND_IP=bound):
        browser().get("/sign-in/alice/")
        [row] = Session.objects.all()
        colleague, stranger = with_cookie(row.session_key), with_cookie(row.session_key)
        stranger.defaults["REMOTE_ADDR"] = "203.0.113.9"

        assert user_of(colleague) == "alice"
        assert user_of(stranger) == (None if bound else "alice")


# --- the sessions there are --------------------------------------------------------------------


def test_the_rows_that_have_keys_are_deleted_and_no_others(people) -> None:
    key = key_from_before("alice", "db")
    bob = browser()
    bob.get("/sign-in/bob/")
    # The first way: it is over already, before the row is gone.
    assert user_of(with_cookie(key)) is None and key in rows()

    exec(compile(DELETE_OLD, "docs/session-keys.md", "exec"), {})  # noqa: S102

    assert rows() == {stored_name(key_of(bob))}
    assert user_of(bob) == "bob"


def test_the_command_is_the_one_in_the_guide(capsys) -> None:
    prompt, said = re.findall(r"```console\n\s*(.*)\n\s*(.*)\n", GUIDE)[0]
    assert prompt == f"$ python manage.py {Command.__module__.rpartition('.')[2]}"

    Command().run_from_argv(["manage.py", "hash_session_keys"])

    assert capsys.readouterr().out.strip() == said.replace("1284", "0")


@pytest.mark.parametrize("engine", ["db", "cached_db"])
def test_djangos_engine_signs_out_who_signed_in_with_ours(people, engine: str) -> None:
    """While both versions run, and when the site goes back to the old one."""

    with override_settings(SESSION_ENGINE=f"{OURS}.{engine}", **ACCEPTED):
        alice = browser()
        alice.get("/sign-in/alice/")
        key = key_of(alice)
        assert user_of(alice) == "alice"

    with override_settings(SESSION_ENGINE=f"{DJANGO}.{engine}"):
        old = with_cookie(key)
        assert user_of(old) is None
        assert old.cookies["sessionid"].value == ""


@pytest.mark.parametrize("accepted", [False, True])
def test_queries_have_keys_only_while_the_setting_is_on(people, accepted: bool) -> None:
    with (
        override_settings(SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS=accepted),
        CaptureQueriesContext(connection) as queries,
    ):
        alice = browser()
        alice.get("/sign-in/alice/")
        assert user_of(alice) == "alice"

    assert (key_of(alice) in repr(queries.captured_queries)) == accepted
    assert key_of(alice) not in everything_stored()


# --- code that uses session keys ---------------------------------------------------------------


def test_the_row_of_a_request_is_found(people, rf) -> None:
    alice = browser()
    alice.get("/sign-in/alice/")
    request = rf.get("/")
    request.session = store("db")(key_of(alice))
    names = {"request": request, "Session": Session}

    exec(compile(FIND_ROW, "docs/session-keys.md", "exec"), names)  # noqa: S102

    assert names["row"].get_decoded()["_auth_user_id"] == people["alice"]


@pytest.mark.parametrize("engine", ["db", "cached_db"])
def test_the_table_says_what_code_with_session_keys_does(people, engine: str) -> None:
    looks, opens, refers, keeps = table("Code that uses session keys")
    new = store(engine)

    def signed_in() -> tuple[str, Session]:
        with override_settings(SESSION_ENGINE=f"{OURS}.{engine}"):
            alice = browser()
            alice.get("/sign-in/alice/")
            assert user_of(alice) == "alice"
        return key_of(alice), Session.objects.get(pk=stored_name(key_of(alice)))

    def run(cell: str, number: int = 0, **names: object) -> object:
        known = {"Session": Session, "SessionStore": new, "stored_name": stored_name, **names}
        return eval(CELL.findall(cell)[number], known)  # noqa: S307

    key, row = signed_in()
    assert not run(looks[0], key=key).exists()  # type: ignore[attr-defined]
    assert run(looks[0], key=key).delete()[0] == 0  # type: ignore[attr-defined]
    assert run(looks[2], key=key).get() == row  # type: ignore[attr-defined]

    with pytest.raises(SuspiciousSession):
        run(opens[0], row=row).get("_auth_user_id")  # type: ignore[attr-defined]
    assert run(opens[2], row=row)["_auth_user_id"] == people["alice"]  # type: ignore[index]
    run(opens[2], 1, row=row)
    assert not new().exists(key) and rows() == set()

    key, row = signed_in()
    assert not Session.objects.filter(pk=key).exists()
    assert run(refers[2], key=key) == row.pk

    name = run(keeps[2], key=key)
    assert CELL.findall(keeps[2])[1] == "SessionStore().delete()"
    new().delete(name)
    assert not new().exists(key) and rows() == set()


# --- the alarm ---------------------------------------------------------------------------------


@pytest.fixture
def leaked(people, caplog: pytest.LogCaptureFixture) -> Callable[[], logging.LogRecord]:
    """What is logged when somebody sends what a session is stored under."""

    caplog.set_level(logging.INFO, "security.audit")

    def send() -> logging.LogRecord:
        alice = browser()
        alice.get("/sign-in/alice/")
        caplog.clear()
        assert user_of(with_cookie(stored_name(key_of(alice)))) is None
        [record] = [item for item in caplog.records if "store_leaked" in item.getMessage()]
        return record

    return send


def test_the_event_looks_as_in_the_guide(leaked) -> None:
    [sample] = re.findall(r"```text\n(.*)\n```", GUIDE)

    record = leaked()

    marker, written = record.getMessage().split(" ", 1)
    assert sample.startswith(marker + " ") and record.levelname == "CRITICAL"
    assert list(json.loads(sample.split(" ", 1)[1])) == list(json.loads(written))


@pytest.mark.filterwarnings("ignore:.*default mailer")
def test_the_administrators_get_an_email_and_only_about_that(leaked) -> None:
    names: dict[str, dict] = {}
    exec(compile(LOGGING, "docs/session-keys.md", "exec"), names)  # noqa: S102
    settings = names["LOGGING"]
    settings["loggers"] = {"session.keys.guide": settings["loggers"]["security.audit"]}
    settings["handlers"]["audit"]["stream"] = StringIO()
    logging.config.dictConfig(settings)
    logger = logging.getLogger("session.keys.guide")
    everyone = ["ops@example.com"] if django.VERSION >= (6, 0) else [("Ops", "ops@example.com")]

    with override_settings(ADMINS=everyone):
        logger.warning('AUDIT_DENIED {"event":"session.terminated"}')
        assert mail.outbox == []
        logger.handle(leaked())

    [message] = mail.outbox
    assert message.to == ["ops@example.com"]
    assert "session.store_leaked" in message.subject


def test_the_other_cause_can_be_told_by_the_address(people, audit) -> None:
    alice = browser()
    alice.get("/sign-in/alice/")
    [began] = audit()
    own, stolen = with_cookie(stored_name(key_of(alice))), with_cookie(stored_name(key_of(alice)))
    stolen.defaults["REMOTE_ADDR"] = "203.0.113.9"

    for http, same in ((own, True), (stolen, False)):
        http.get("/me/")
        [event] = audit()
        assert (event["uid"], event["sid"]) == (began["uid"], began["sid"])
        assert (event["ip_hash"] == began["ip_hash"]) == same


def test_nothing_is_said_once_the_session_is_gone(people, audit) -> None:
    alice = browser()
    alice.get("/sign-in/alice/")
    name = stored_name(key_of(alice))
    alice.get("/sign-out/")
    audit()

    with_cookie(name).get("/me/")

    assert audit() == []


# --- what it does not do -----------------------------------------------------------------------


def test_whoever_can_write_to_the_table_gets_in(people) -> None:
    """As the guide admits: the hash of a key of one's own can be worked out."""

    alice = browser()
    alice.get("/sign-in/alice/")
    [row] = Session.objects.all()
    row.session_key = stored_name("k" * 32)
    row.save(force_insert=True)

    assert user_of(with_cookie("k" * 32)) == "alice"
