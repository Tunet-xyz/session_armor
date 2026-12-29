"""docs/sessions.md and docs/testing.md: their tables and their code against the library."""

from __future__ import annotations

import re
from pathlib import Path

from django.contrib.auth import get_user_model
from django.http import HttpResponse
from django.test import override_settings
from django.urls import path

from session_armor import _provider_records, _served
from session_armor._primitives import (
    closed_entry,
    connection_refused_entry,
    ended_entry,
    established_entry,
    refused_entry,
)
from session_armor.adapters.django import sessions
from session_armor.adapters.django.testing import force_login

DOCS = Path(__file__).resolve().parents[1] / "docs"
SESSIONS = (DOCS / "sessions.md").read_text(encoding="utf-8")
TESTING = (DOCS / "testing.md").read_text(encoding="utf-8")
CELL = re.compile(r"`([^`]+)`")


def section(guide: str, heading: str) -> str:
    return guide.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]


def tables(text: str) -> list[dict[str, str]]:
    """Each table of a text: the name in a row's first cell, and the second cell."""

    found: list[dict[str, str]] = []
    for block in re.findall(r"(?:^\|.*\n)+", text, re.MULTILINE):
        rows = [row.strip("| ").split(" | ", 1) for row in block.splitlines()[2:]]
        found.append({CELL.findall(name)[0]: said for name, said in rows})
    return found


EVENTS, COMMON, ESTABLISHED, ENDED, CONNECTION = tables(section(SESSIONS, "Audit events"))


def test_the_tables_have_every_event_and_field() -> None:
    assert EVENTS.keys() == {
        "session.established",
        "session.refused",
        "session.ended",
        "session.terminated",
        "session.connection_closed",
        "session.connection_refused",
    }
    everywhere = {"event", *COMMON} - {"rid"}

    began = established_entry(
        "ada", "a" * 64, "hash", methods=["pwd"], issuer="https://id.example", first_use=True
    )
    assert began.keys() == everywhere | ESTABLISHED.keys()

    one = ended_entry("ada", ["a" * 64], "signed_out", 1, ip_hash="hash")
    more = ended_entry("ada", ["a" * 64, "b" * 64], "any", 2, "mfa", 1, "staff", "jti", "hash")
    assert one.keys() == everywhere | {"reason", "count"}
    assert more.keys() == everywhere | ENDED.keys()

    assert refused_entry("ada", "session_limit", "hash").keys() == everywhere - {"sid"} | {"reason"}

    closed = closed_entry("ada", "a" * 64, "session_ended", "websocket", "hash", "staff")
    assert closed.keys() == everywhere | CONNECTION.keys() - {"origin", "factors"}
    without = closed_entry("ada", "a" * 64, "session_ended", "stream", "hash")
    assert without.keys() == closed.keys() - {"actor"}

    what = ("ada", "a" * 64, "foreign_origin", "websocket", "hash")
    more = {"factors": ("ip",), "origin": "https://elsewhere.example", "actor": "staff"}
    not_opened = connection_refused_entry(*what, **more)
    assert not_opened.keys() == everywhere | CONNECTION.keys()
    assert connection_refused_entry(*what).keys() == not_opened.keys() - more.keys()


def test_the_reasons_are_those_the_code_gives() -> None:
    source = Path(_served.__file__).parent
    code = "\n".join(file.read_text(encoding="utf-8") for file in sorted(source.rglob("*.py")))
    reasons = {_served.SIGNED_OUT, _served.REPLACED, _provider_records.ENDED_REASON}
    for reason in ("ended_on_request", "session_limit", "credential_changed"):
        assert f'"{reason}"' in code
        reasons.add(reason)

    assert set(CELL.findall(ENDED["reason"])) == reasons

    refused = section(SESSIONS, "Audit events").split("`session.refused` has a `reason`:")[1]
    assert CELL.findall(refused.split("\n\n")[0])[0] == "session_limit"
    assert f"`{_provider_records.ENDED_REASON}`" in refused.split("\n\n")[0]


# --- the sample for a TestCase ---------------------------------------------------------------


def end_all(request) -> HttpResponse:
    sessions.end_all_sessions(request.user)
    return HttpResponse()


urlpatterns = [path("sessions/end-all/", end_all)]

(_SAMPLE,) = re.findall(
    r"```python\n(.*?)```", section(TESTING, "Audit events in Django's `TestCase`"), re.DOTALL
)
_names: dict[str, type] = {}
exec(compile(_SAMPLE, "docs/testing.md", "exec"), _names)  # noqa: S102

SITE = override_settings(
    ROOT_URLCONF=__name__,
    MIDDLEWARE=[
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "session_armor.adapters.django.SessionSecurityMiddleware",
    ],
    SESSION_ARMOR_STATE_KEY="k" * 32,
    SESSION_ARMOR_REQUIRE_ESTABLISH=True,
    SESSION_ARMOR_REGISTRY="session_armor.adapters.django.registry.store.DatabaseSessionRegistry",
)

# Collected and run as the Django test that it is.
SignOutEverywhere = SITE(_names["SignOutEverywhere"])


@SITE
def test_the_event_waits_for_the_commit_in_a_test(
    db, client, caplog, django_capture_on_commit_callbacks
) -> None:
    """Why the sample asks for the callbacks. pytest-django's fixture is the same."""

    ada = get_user_model().objects.create_user("ada")
    caplog.set_level("INFO", "security.audit")

    def reasons() -> list[str]:
        force_login(client, ada)
        caplog.clear()
        client.post("/sessions/end-all/")
        return re.findall(r'"reason":"([a-z_]+)"', caplog.text)

    assert reasons() == []
    with django_capture_on_commit_callbacks(execute=True):
        assert reasons() == []
    assert re.findall(r'"reason":"([a-z_]+)"', caplog.text) == ["ended_on_request"]
