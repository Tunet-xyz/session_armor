"""docs/siem.md: its code is run, and its tables are compared with what the code does."""

from __future__ import annotations

import json
import logging
import logging.config
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

from session_armor import (
    AuditSealer,
    ClientContext,
    SessionArmorConfig,
    SessionGuard,
    SessionIdentity,
    __version__,
    parse_audit_line,
    siem,
)
from session_armor.siem import ECSFormatter, OCSFFormatter, to_ecs, to_ocsf

from .test_siem import EVENTS, KEY, NOW, line, record

ROOT = Path(__file__).resolve().parents[1]
GUIDE = (ROOT / "docs" / "siem.md").read_text(encoding="utf-8")
LOGGING, READ_LINE, TRANSLATE, SUBCLASS = re.findall(r"```python\n(.*?)```", GUIDE, re.DOTALL)
SAMPLES = [json.loads(block) for block in re.findall(r"```json\n(.*?)```", GUIDE, re.DOTALL)]
CELL = re.compile(r"`([^`]+)`")


def table(heading: str) -> list[list[str]]:
    """The rows of the first table under a heading."""

    section = GUIDE.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]
    rows = [text for text in section.splitlines() if text.startswith("|")]
    return [[cell.strip() for cell in row.strip("|").split(" | ")] for row in rows[2:]]


def at(document: object, path: str) -> object:
    for name in path.split("."):
        document = document.get(name) if isinstance(document, dict) else None
    return document


def both(event: dict[str, object], level: int = logging.INFO) -> tuple[dict, dict]:
    options = {"service": "shop", "time": NOW, "level": level}
    return to_ocsf(event, **options), to_ecs(event, **options)  # type: ignore[arg-type]


def test_the_logging_settings_are_accepted_and_write_the_samples() -> None:
    names: dict[str, dict] = {}
    exec(compile(LOGGING, "docs/siem.md", "exec"), names)  # noqa: S102
    settings = names["LOGGING"]
    assert settings["loggers"].keys() == {SessionArmorConfig(state_key=KEY).audit_logger_name}
    settings["loggers"] = {"siem.guide": settings["loggers"]["security.audit"]}
    logging.config.dictConfig(settings)
    (handler,) = logging.getLogger("siem.guide").handlers
    event = {**EVENTS["stolen"], "factors": ["user_agent"]}
    written = record(line(event), logging.WARNING, created=NOW)

    documents = [
        json.loads(handler.format(written)),
        json.loads(ECSFormatter(service="shop").format(written)),
    ]

    # The package's version is that of the release the guide was written with.
    SAMPLES[0]["metadata"]["product"]["version"] = __version__
    assert isinstance(handler.formatter, OCSFFormatter)
    assert documents == SAMPLES


def test_the_versions_named_are_those_of_the_code() -> None:
    assert f"version {siem.OCSF_VERSION}, which" in GUIDE
    assert f"version {siem.ECS_VERSION}, which" in GUIDE
    assert f"compared with ECS {siem.ECS_VERSION} only" in GUIDE


def test_the_table_of_events_is_complete_and_right() -> None:
    rows = table("What each event becomes")

    assert sorted(CELL.findall(row[0])[0] for row in rows) == sorted(siem._ECS_EVENTS)
    for name, ocsf, ecs in rows:
        samples = [e for e in EVENTS.values() if e["event"] == CELL.findall(name)[0]]
        assert samples, name
        for sample in samples:
            event, document = both(sample)
            (told,) = CELL.findall(ocsf)
            assert told == (event["type_name"] if ":" in told else event["class_name"])
            *categories, kind = CELL.findall(ecs)
            if sample.get("first_use"):
                categories = ["session"]  # the text says so
            assert (document["event"]["category"], document["event"]["type"]) == (
                categories,
                [kind],
            )


def test_the_table_of_fields_is_complete_and_right() -> None:
    rows = {CELL.findall(row[0])[0]: row[1:] for row in table("Where the fields go")}
    # The text and the impersonation guide have the others.
    written = {name for event in EVENTS.values() for name in event} - {"invoice"}
    others = {"actor", "why", "expires_at", "count", "credential", "impersonations"}
    others |= {"type", "issued_at", "actor_sid"}
    assert rows.keys() == written - others

    for field, (ocsf, ecs) in rows.items():
        samples = [e for e in EVENTS.values() if e.get(field) and e["event"] in siem._ECS_EVENTS]
        assert samples, field
        for sample in samples:
            if field == "signal" and sample["event"] not in (
                "session.ended",
                "session.provider_signal",
            ):
                continue
            event, document = both(sample)
            value, acted = sample[field], "actor" in sample
            in_ocsf = [at(event, path) for path in CELL.findall(ocsf)]
            in_ecs = at(document, CELL.findall(ecs)[0])
            if field == "uid" and acted:
                in_ecs = at(document, "user.effective.id")
                in_ocsf.append(at(event, "unmapped.uid"))
            if field == "methods":
                assert in_ocsf[0], sample
                in_ocsf = [value]
            if field == "duration_ms":
                assert in_ecs == value * 1_000_000 and "nanoseconds" in ecs  # type: ignore[operator]
                in_ecs = value
            assert value in in_ocsf, (field, sample)
            assert in_ecs in (value, [value]), (field, sample)

    acted, document = both(EVENTS["impersonation started"])
    own = EVENTS["impersonation started"]["actor_sid"]
    assert at(acted, "actor.session.uid") == at(document, "session_armor.actor_sid") == own


# --- the rules --------------------------------------------------------------------------------

CONDITION = re.compile(r'([a-z_.]+) (?:=|:) (?:"([^"]+)"|(\d+)|\(([0-9 or]+)\))')


def matches(document: dict, rule: str) -> bool:
    """Whether a rule of the table finds this event."""

    conditions = rule.split(" and ")
    for condition in conditions:
        found = CONDITION.fullmatch(condition)
        assert found, condition
        path, text, number, several = found.groups()
        wanted = [text] if text else [int(n) for n in (number or several).split(" or ")]
        value = at(document, path)
        if not any(item in wanted for item in (value if isinstance(value, list) else [value])):
            return False
    return True


def recorded() -> Iterator[tuple[str, dict, dict]]:
    """An example of all that can reach the logger, in both forms."""

    for name, event in EVENTS.items():
        yield name, *both(event, logging.CRITICAL if name == "leaked" else logging.INFO)
    altered = {**EVENTS["stolen"], "reason": "state_integrity_failure"}
    yield "altered", *both(altered, logging.WARNING)
    yield "unauthenticated", *both({**EVENTS["refused"], "status": 401})
    texts = {
        "lost": ("Security audit failed while recording an ended session", logging.CRITICAL),
        "unreadable": ('AUDIT {"event":', logging.INFO),
        "plain": ("The log was rotated", logging.INFO),
    }
    for name, (text, level) in texts.items():
        made = record(text, level)
        ocsf = json.loads(OCSFFormatter(service="shop").format(made))
        yield name, ocsf, json.loads(ECSFormatter(service="shop").format(made))


def test_each_rule_finds_what_it_says_and_nothing_else() -> None:
    expected = [
        {"leaked"},
        {"stolen", "connection refused to a stolen cookie"},
        {"altered"},
        {"not let in"},
        {"connection refused"},
        {"impersonation started"},
        {"refused", "unauthenticated"},
        {"lost"},
        {"unreadable"},
    ]
    rows = table("Rules to start with")
    assert len(rows) == len(expected)

    for (said, ocsf, ecs), names in zip(rows, expected, strict=True):
        ocsf_rule, ecs_rule = CELL.findall(ocsf)[0], CELL.findall(ecs)[0]
        found = [(name, matches(a, ocsf_rule), matches(b, ecs_rule)) for name, a, b in recorded()]
        assert {name for name, in_ocsf, _ in found if in_ocsf} == names, said
        assert {name for name, _, in_ecs in found if in_ecs} == names, said


def test_servers_with_different_keys_look_like_altered_state(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """As the second rule says."""

    alice, desk = SessionIdentity("alice"), ClientContext("192.0.2.7", "Desk/1.0")
    one, other = (
        SessionGuard(SessionArmorConfig(state_key=key, require_establish=True))
        for key in (KEY, "another key " * 4)
    )
    session: dict[str, object] = {}
    one.establish(session, alice, desk, now=NOW)

    verdict = other.evaluate(session, alice, desk, now=NOW + 5)

    assert verdict.violation == "state_integrity_failure"
    assert '"reason":"state_integrity_failure"' in caplog.text


# --- the rest of the code ---------------------------------------------------------------------


@pytest.mark.parametrize("formatter", [OCSFFormatter, ECSFormatter])
def test_the_line_is_read_from_a_stored_record(formatter: type) -> None:
    text = line(EVENTS["stolen"], AuditSealer(KEY))
    names = {"record": formatter(service="shop").format(record(text))}
    code = READ_LINE
    if formatter is ECSFormatter:
        assert 'stored["event"]["original"]' in code
        code = code.replace('stored["raw_data"]', 'stored["event"]["original"]')

    exec(compile(code, "docs/siem.md", "exec"), names)  # noqa: S102

    assert names["event"] == parse_audit_line(text)


def test_a_stored_line_is_translated() -> None:
    names = {"line": line(EVENTS["stolen"]), "written_at": NOW}

    exec(compile(TRANSLATE, "docs/siem.md", "exec"), names)  # noqa: S102

    assert names["translated"] == both(EVENTS["stolen"], logging.WARNING)[0]


def test_a_formatter_is_extended() -> None:
    names: dict = {}

    exec(compile(SUBCLASS, "docs/siem.md", "exec"), names)  # noqa: S102

    written = names["ShopFormatter"](service="shop").format(record(line(EVENTS["request"])))
    assert json.loads(written)["organization"] == {"id": "acme"}
