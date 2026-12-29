"""Sealed audit events: altered, forged, replayed and missing events are detected."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
import time

import pytest
from django.http import HttpResponse
from django.test import RequestFactory, override_settings

from session_armor import (
    AuditEmissionError,
    AuditLogReport,
    AuditSealer,
    SessionConfigurationError,
    audit_integrity,
    parse_audit_line,
    verify_audit_entry,
    verify_audit_log,
)
from session_armor.adapters.django import AuditMiddleware
from session_armor.adapters.django import checks as armor_checks
from session_armor.adapters.django import utils as armor_utils

KEY = b"k" * 32
OTHER_KEY = b"o" * 32


def line(entry: dict[str, object], prefix: str = "AUDIT") -> str:
    return f"{prefix} " + json.dumps(entry, separators=(",", ":"), sort_keys=True)


def sealed_lines(count: int, sealer: AuditSealer | None = None) -> list[str]:
    sealer = sealer or AuditSealer(KEY)
    return [line(sealer.seal({"event": "request.completed", "n": index})) for index in range(count)]


class TestSealer:
    def test_a_sealed_entry_carries_a_chain_a_number_and_a_mac(self) -> None:
        sealer = AuditSealer(KEY)

        first = sealer.seal({"event": "a", "uid": "42"})
        second = sealer.seal({"event": "b"})

        assert set(first) == {"event", "uid", "chain", "seq", "mac"}
        assert (first["seq"], second["seq"]) == (1, 2)
        assert first["chain"] == second["chain"] == sealer.chain
        assert len(sealer.chain) == 32 and len(str(first["mac"])) == 64
        assert verify_audit_entry(first, KEY) is True
        assert verify_audit_entry(second, "k" * 32) is True

    def test_each_sealer_has_its_own_chain(self) -> None:
        assert AuditSealer(KEY).chain != AuditSealer(KEY).chain

    def test_a_reserved_position_is_used_for_every_form_of_one_event(self) -> None:
        sealer = AuditSealer(KEY)
        position = sealer.next_sequence()

        full = sealer.seal({"event": "a", "detail": "x" * 10}, position)
        reduced = sealer.seal({"event": "a", "truncated": True}, position)

        assert full["seq"] == reduced["seq"] == 1
        assert full["mac"] != reduced["mac"]
        assert sealer.seal({"event": "b"})["seq"] == 2

    def test_an_entry_cannot_bring_its_own_seal_fields(self) -> None:
        sealer = AuditSealer(KEY)

        for field in ("chain", "seq", "mac"):
            with pytest.raises(ValueError, match="already carries seal fields"):
                sealer.seal({"event": "a", field: 1})
        assert sealer.seal({"event": "a"})["seq"] == 1

    def test_a_forked_process_starts_its_own_chain(self, monkeypatch: pytest.MonkeyPatch) -> None:
        sealer = AuditSealer(KEY)
        parent = sealer.seal({"event": "a"})

        monkeypatch.setattr(audit_integrity.os, "getpid", lambda: 999_999_999)
        child = sealer.seal({"event": "a"})
        again = sealer.seal({"event": "a"})

        assert child["chain"] != parent["chain"]
        assert (child["seq"], again["seq"]) == (1, 2)
        assert again["chain"] == child["chain"]

    def test_numbers_are_unique_under_concurrent_sealing(self) -> None:
        sealer = AuditSealer(KEY)
        numbers: list[object] = []

        def work() -> None:
            for _ in range(200):
                numbers.append(sealer.seal({"event": "a"})["seq"])

        threads = [threading.Thread(target=work) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert sorted(numbers) == list(range(1, 1_601))  # type: ignore[type-var]

    @pytest.mark.parametrize("key", [b"k" * 31, "k" * 31, "", 12345, None, ["k" * 32]])
    def test_a_short_or_mistyped_key_is_refused_everywhere(self, key: object) -> None:
        with pytest.raises(SessionConfigurationError, match="audit signing key"):
            AuditSealer(key)  # type: ignore[arg-type]
        with pytest.raises(SessionConfigurationError, match="audit signing key"):
            verify_audit_entry({}, key)  # type: ignore[arg-type]
        with pytest.raises(SessionConfigurationError, match="audit signing key"):
            verify_audit_log([], key)  # type: ignore[arg-type]

    def test_bytes_text_and_bytearray_keys_are_the_same_key(self) -> None:
        entry = AuditSealer(bytearray(KEY)).seal({"event": "a"})

        assert verify_audit_entry(entry, KEY)
        assert verify_audit_entry(entry, KEY.decode())

    def test_the_mac_is_not_a_plain_hmac_of_the_key(self) -> None:
        import hashlib
        import hmac

        entry = AuditSealer(KEY).seal({"event": "a"})
        body = {name: value for name, value in entry.items() if name != "mac"}
        plain = hmac.digest(
            KEY,
            json.dumps(body, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode(),
            hashlib.sha256,
        ).hex()

        assert entry["mac"] != plain


class TestVerifyEntry:
    @pytest.mark.parametrize(
        "change",
        [
            {"uid": "1"},
            {"event": "request.failed"},
            {"seq": 2},
            {"chain": "0" * 32},
            {"extra": "added"},
            {"mac": "0" * 64},
        ],
    )
    def test_any_change_breaks_the_seal(self, change: dict[str, object]) -> None:
        entry = AuditSealer(KEY).seal({"event": "request.completed", "uid": "42"})

        assert verify_audit_entry({**entry, **change}, KEY) is False

    def test_a_removed_field_and_another_key_break_the_seal(self) -> None:
        entry = AuditSealer(KEY).seal({"event": "request.completed", "uid": "42"})
        without_uid = {name: value for name, value in entry.items() if name != "uid"}

        assert verify_audit_entry(without_uid, KEY) is False
        assert verify_audit_entry(entry, OTHER_KEY) is False

    @pytest.mark.parametrize(
        "seal",
        [
            {},
            {"chain": "c" * 32, "seq": 1},
            {"chain": "short", "seq": 1, "mac": "0" * 64},
            {"chain": "C" * 32, "seq": 1, "mac": "0" * 64},
            {"chain": 5, "seq": 1, "mac": "0" * 64},
            {"chain": "c" * 32, "seq": 0, "mac": "0" * 64},
            {"chain": "c" * 32, "seq": True, "mac": "0" * 64},
            {"chain": "c" * 32, "seq": "1", "mac": "0" * 64},
            {"chain": "c" * 32, "seq": 1.0, "mac": "0" * 64},
            {"chain": "c" * 32, "seq": 2**53, "mac": "0" * 64},
            {"chain": "c" * 32, "seq": 1, "mac": "0" * 63},
            {"chain": "c" * 32, "seq": 1, "mac": 5},
        ],
    )
    def test_a_malformed_seal_never_verifies(self, seal: dict[str, object]) -> None:
        assert verify_audit_entry({"event": "a", **seal}, KEY) is False

    def test_values_that_are_not_events_never_verify(self) -> None:
        entry = AuditSealer(KEY).seal({"event": "a"})

        assert verify_audit_entry("text", KEY) is False  # type: ignore[arg-type]
        assert verify_audit_entry({**entry, "value": float("nan")}, KEY) is False
        assert verify_audit_entry({**entry, "value": {1, 2}}, KEY) is False


class TestParseLine:
    def test_the_event_is_read_after_any_formatter_prefix(self) -> None:
        assert parse_audit_line('AUDIT {"event":"a"}') == {"event": "a"}
        assert parse_audit_line('2026-01-01 WARNING security.audit AUDIT_DENIED {"a":1}\n') == {
            "a": 1
        }

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "an ordinary log line",
            'AUDITED {"event":"a"}',
            "AUDIT not-json",
            "AUDIT {broken",
            'AUDIT ["list"]',
            'INFO {"event":"a"}',
        ],
    )
    def test_other_lines_are_not_events(self, text: str) -> None:
        assert parse_audit_line(text) is None

    def test_a_value_that_is_not_text_is_not_a_line(self) -> None:
        assert parse_audit_line(b'AUDIT {"a":1}') is None  # type: ignore[arg-type]


class TestVerifyLog:
    def test_an_untouched_log_verifies(self) -> None:
        report = verify_audit_log(["server started", *sealed_lines(4), ""], KEY)

        assert report == AuditLogReport(
            verified=4, invalid=(), unsigned=(), gaps=(), replayed=(), skipped=2
        )
        assert report.ok is True

    def test_a_removed_event_is_a_gap(self) -> None:
        lines = sealed_lines(5)
        chain = json.loads(lines[0].split(" ", 1)[1])["chain"]

        report = verify_audit_log([lines[0], lines[1], lines[4]], KEY)

        assert report.gaps == ((3, chain, 3, 5),)
        assert report.verified == 3
        assert report.ok is False

    def test_an_altered_event_is_invalid(self) -> None:
        lines = sealed_lines(3)
        lines[1] = lines[1].replace('"n":1', '"n":9')

        report = verify_audit_log(lines, KEY)

        assert report.invalid == (2,)
        assert report.verified == 2
        # The altered line's number is not trusted, so the next one is a gap.
        assert [(number, expected, found) for number, _c, expected, found in report.gaps] == [
            (3, 2, 3)
        ]

    def test_a_forged_event_is_invalid_or_unsigned(self) -> None:
        lines = sealed_lines(2)
        forged = line({"event": "request.completed", "chain": "f" * 32, "seq": 1, "mac": "0" * 64})
        bare = line({"event": "request.completed", "uid": "attacker"}, "AUDIT_DENIED")
        partial = line({"event": "request.completed", "seq": 3})

        report = verify_audit_log([*lines, forged, bare, partial], KEY)

        assert report.invalid == (3, 5)
        assert report.unsigned == (4,)
        assert report.ok is False

    def test_a_copied_or_reordered_event_is_a_replay(self) -> None:
        lines = sealed_lines(3)

        copied = verify_audit_log([lines[0], lines[1], lines[1], lines[2]], KEY)
        reordered = verify_audit_log([lines[1], lines[0], lines[2]], KEY)

        assert copied.replayed == (3,)
        assert copied.verified == 3 and copied.gaps == ()
        assert reordered.replayed == (2,)
        assert reordered.ok is False

    def test_chains_of_several_processes_are_tracked_separately(self) -> None:
        first, second = sealed_lines(3), sealed_lines(3)
        interleaved = [first[0], second[0], first[1], second[1], second[2], first[2]]

        assert verify_audit_log(interleaved, KEY).ok is True
        report = verify_audit_log([first[0], second[0], second[2], first[1]], KEY)
        assert [(number, expected, found) for number, _c, expected, found in report.gaps] == [
            (3, 2, 3)
        ]

    def test_a_rotated_log_may_start_mid_chain_unless_told_otherwise(self) -> None:
        lines = sealed_lines(4)[2:]

        assert verify_audit_log(lines, KEY).ok is True
        strict = verify_audit_log(lines, KEY, chains_start_at_one=True)
        assert [(number, expected, found) for number, _c, expected, found in strict.gaps] == [
            (1, 1, 3)
        ]
        assert verify_audit_log(sealed_lines(2), KEY, chains_start_at_one=True).ok is True

    def test_the_wrong_key_verifies_nothing(self) -> None:
        report = verify_audit_log(sealed_lines(2), OTHER_KEY)

        assert (report.verified, report.invalid) == (0, (1, 2))

    def test_lines_are_consumed_lazily_and_once(self) -> None:
        report = verify_audit_log(iter(sealed_lines(3)), KEY)

        assert report.verified == 3


class FakeUser:
    is_authenticated = True
    sub = "user-456"
    pk = 42


def make_request(path: str = "/test/"):
    request = RequestFactory().get(path)
    request.user = FakeUser()
    request.META["REMOTE_ADDR"] = "10.0.0.1"
    request.META["HTTP_USER_AGENT"] = "Test/1.0"
    return request


def ok(_request):
    return HttpResponse("OK")


@pytest.fixture(autouse=True)
def fresh_sealers():
    armor_utils._sealer_for.cache_clear()
    yield
    armor_utils._sealer_for.cache_clear()


def messages(caplog) -> list[str]:
    return [record.getMessage() for record in caplog.records if record.name == "security.audit"]


class TestMiddlewareSealing:
    def test_events_are_unsealed_by_default(self, caplog) -> None:
        with caplog.at_level(logging.DEBUG, logger="security.audit"):
            AuditMiddleware(ok)(make_request())

        (message,) = messages(caplog)
        assert not {"chain", "seq", "mac"} & set(json.loads(message.split(" ", 1)[1]))
        assert verify_audit_log([message], KEY).unsigned == (1,)

    @override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=KEY)
    def test_every_event_is_sealed_and_the_log_verifies(self, caplog) -> None:
        middleware = AuditMiddleware(ok)
        with caplog.at_level(logging.DEBUG, logger="security.audit"):
            for _ in range(3):
                middleware(make_request())
            AuditMiddleware(lambda _request: HttpResponse(status=403))(make_request())

        lines = messages(caplog)
        report = verify_audit_log(lines, KEY, chains_start_at_one=True)
        assert report == AuditLogReport(
            verified=4, invalid=(), unsigned=(), gaps=(), replayed=(), skipped=0
        )
        assert [json.loads(text.split(" ", 1)[1])["seq"] for text in lines] == [1, 2, 3, 4]
        assert lines[3].startswith("AUDIT_DENIED ")
        tampered = [lines[0], lines[1].replace("user-456", "user-999"), lines[3]]
        assert verify_audit_log(tampered, KEY).ok is False

    @override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY="t" * 32)
    def test_a_text_key_seals_like_its_bytes(self, caplog) -> None:
        with caplog.at_level(logging.DEBUG, logger="security.audit"):
            AuditMiddleware(ok)(make_request())

        assert verify_audit_log(messages(caplog), b"t" * 32).ok is True

    @override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=KEY)
    def test_a_dropped_line_uses_no_event_number(self, caplog) -> None:
        middleware = AuditMiddleware(ok)
        denied = AuditMiddleware(lambda _request: HttpResponse(status=403))

        class Shouting(AuditMiddleware):
            def format_entry(self, entry):
                return super().format_entry(entry)

        with caplog.at_level(logging.WARNING, logger="security.audit"):
            middleware(make_request())  # DEBUG: dropped
            Shouting(ok)(make_request())  # DEBUG with a custom formatter: dropped
            denied(make_request())
            middleware(make_request())
            denied(make_request())

        assert verify_audit_log(messages(caplog), KEY, chains_start_at_one=True) == AuditLogReport(
            verified=2, invalid=(), unsigned=(), gaps=(), replayed=(), skipped=0
        )

    @override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=KEY)
    def test_a_reduced_oversized_event_is_sealed_with_one_number(self, caplog) -> None:
        class Referer(AuditMiddleware):
            def get_extra_fields(self, request, response):
                return {"referer": request.META.get("HTTP_REFERER", "")}

        wide = "\U0001f600" * 500
        request = make_request("/" + wide)
        request.META["HTTP_USER_AGENT"] = wide
        request.META["HTTP_REFERER"] = wide
        with caplog.at_level(logging.DEBUG, logger="security.audit"):
            Referer(lambda _request: HttpResponse(status=403))(request)
            AuditMiddleware(ok)(make_request())

        lines = messages(caplog)
        first = json.loads(lines[0].split(" ", 1)[1])
        assert first["truncated"] is True and first["seq"] == 1
        assert verify_audit_log(lines, KEY, chains_start_at_one=True).verified == 2

    @override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=KEY)
    @pytest.mark.parametrize("field", ["chain", "seq", "mac"])
    def test_hooks_cannot_supply_or_alter_the_seal(self, field: str) -> None:
        class Identity(AuditMiddleware):
            def get_user_identity(self, request):
                return {"uid": "42", field: "forged"}

        class Extra(AuditMiddleware):
            def get_extra_fields(self, request, response):
                return {field: "forged"}

        class BeforeLog(AuditMiddleware):
            def before_log(self, request, response, entry):
                return {**entry, field: "forged"}

        for middleware in (Identity, Extra, BeforeLog):
            with pytest.raises(AuditEmissionError):
                middleware(ok)(make_request())

    @pytest.mark.parametrize("field", ["chain", "seq", "mac"])
    def test_without_a_signing_key_the_seal_names_stay_ordinary_fields(
        self, caplog, field: str
    ) -> None:
        class Extra(AuditMiddleware):
            def get_extra_fields(self, request, response):
                return {field: "supply-chain-7"}

        class BeforeLog(AuditMiddleware):
            def before_log(self, request, response, entry):
                return {**entry, field: "added"}

        with caplog.at_level(logging.DEBUG, logger="security.audit"):
            Extra(ok)(make_request())
            BeforeLog(ok)(make_request())

        first, second = (json.loads(text.split(" ", 1)[1]) for text in messages(caplog))
        assert (first[field], second[field]) == ("supply-chain-7", "added")

    @override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=KEY)
    def test_a_custom_formatter_receives_the_sealed_event(self, caplog) -> None:
        seen: list[dict[str, object]] = []

        class Capturing(AuditMiddleware):
            def format_entry(self, entry):
                seen.append(dict(entry))
                return super().format_entry(entry)

        with caplog.at_level(logging.DEBUG, logger="security.audit"):
            Capturing(ok)(make_request())

        assert verify_audit_entry(seen[0], KEY) is True

    @pytest.mark.parametrize("key", ["short", b"k" * 31, 12345, ["k" * 32]])
    def test_an_unusable_signing_key_is_a_configuration_error(self, key: object) -> None:
        with override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=key):
            with pytest.raises(SessionConfigurationError, match="SESSION_ARMOR_AUDIT_SIGNING_KEY"):
                armor_utils._audit_sealer()
            messages_ = armor_checks.check_configuration()
        assert "session_armor.E001" in [message.id for message in messages_]

    @pytest.mark.parametrize("key", [None, "", b""])
    def test_an_unset_signing_key_turns_sealing_off(self, key: object) -> None:
        with override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=key):
            assert armor_utils._audit_sealer() is None

    def test_one_chain_is_shared_by_a_process_and_a_new_key_starts_another(self) -> None:
        with override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=KEY):
            first = armor_utils._audit_sealer()
            assert armor_utils._audit_sealer() is first
            assert armor_utils._audit_sealer() is armor_utils._sealer_for(bytes(bytearray(KEY)))
        with override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY=bytearray(OTHER_KEY)):
            second = armor_utils._audit_sealer()
        assert first is not None and second is not None
        assert second.chain != first.chain


def test_verification_does_not_need_django() -> None:
    script = (
        "import sys, json\n"
        "from session_armor import AuditSealer, verify_audit_log\n"
        "s = AuditSealer(b'k' * 32)\n"
        "lines = ['AUDIT ' + json.dumps(s.seal({'event': 'a'})) for _ in range(2)]\n"
        "assert verify_audit_log(lines, b'k' * 32).ok\n"
        "assert 'django' not in sys.modules\n"
    )

    subprocess.run([sys.executable, "-c", script], check=True, timeout=60)  # noqa: S603


# --- found in review: an audit line that cannot be read is not some other line ----------------


def test_a_field_named_twice_is_altered_not_verified() -> None:
    (original,) = sealed_lines(1)
    # A reader that keeps the first value of a repeated name sees another event.
    forged = original.replace('{"', '{"event":"request.completed","', 1)
    nested = original.replace('{"', '{"extra":{"a":1,"a":2},"', 1)

    assert verify_audit_log([original], KEY).ok
    for tampered in (forged, nested):
        assert parse_audit_line(tampered) is None
        report = verify_audit_log([tampered], KEY)
        assert (report.ok, report.verified, report.invalid, report.skipped) == (False, 0, (1,), 0)


@pytest.mark.parametrize(
    "damage",
    [
        lambda text: text[:-1],  # the closing brace removed
        lambda text: text[: len(text) // 2],  # cut short
        lambda text: text.replace(":", ";", 1),  # no longer JSON
        lambda text: text + "}",  # something after the event
    ],
)
def test_an_audit_line_that_cannot_be_read_is_altered_not_skipped(damage) -> None:
    first, second, third = sealed_lines(3)

    report = verify_audit_log([first, damage(second), third], KEY)

    assert report.invalid == (2,) and report.skipped == 0
    # And the event it was is missing from the chain.
    assert [gap[0] for gap in report.gaps] == [3]


def test_a_line_that_is_no_audit_line_is_still_skipped() -> None:
    (sealed,) = sealed_lines(1)
    others = [
        "INFO django.request GET /health 200",
        "CRITICAL security.audit Security audit failed while recording an ended session",
        "AUDIT is the prefix of an audit line",
        "",
    ]

    report = verify_audit_log([*others, sealed], KEY)

    assert (report.ok, report.verified, report.skipped) == (True, 1, len(others))


def test_deeply_nested_json_is_refused_and_does_not_raise() -> None:
    hostile = "AUDIT " + '{"a":' * 100_000 + "1" + "}" * 100_000

    assert parse_audit_line(hostile) is None
    assert verify_audit_log([hostile], KEY).invalid == (1,)


# --- found in a second review: a line that only mentions the marker ----------------------------


@pytest.mark.parametrize(
    "other",
    [
        "WARNING django.request Not Found: /AUDIT {",
        'INFO app search q="how to AUDIT {x}"',
        "ERROR app ValueError: bad template: MYAUDIT {name}",
        'INFO app MYAUDIT {"a": 1}',
        'INFO app NO_AUDIT_DENIED {"a": 1}',
    ],
)
def test_a_line_of_another_logger_that_mentions_the_marker_is_skipped(other: str) -> None:
    first, second = sealed_lines(2)

    report = verify_audit_log([first, other, second], KEY)

    assert (report.ok, report.verified, report.skipped) == (True, 2, 1)
    assert parse_audit_line(other) is None


def test_what_is_shaped_like_an_audit_event_is_still_judged() -> None:
    first, second = sealed_lines(2)

    # Cut short after its first field name: an audit event that cannot be read.
    cut = second[: second.index('{"') + 8]
    assert verify_audit_log([first, cut], KEY).invalid == (2,)
    # A whole event with no seal, wherever in a line it stands, is unsigned:
    # the verifier cannot tell another logger's text from a forged event.
    injected = 'WARNING django.request Not Found: /x AUDIT {"event": "session.ended"}'
    report = verify_audit_log([first, injected, second], KEY)
    assert (report.unsigned, report.invalid) == ((2,), ())
    # A formatter may put anything that is not part of a word before the marker.
    assert verify_audit_log([f"security.audit:{first}"], KEY).ok


# --- found in review: the marker is not sealed, so it must not decide what is judged -----------


def event_of(number: int, sealer: AuditSealer, **fields: object) -> dict[str, object]:
    return sealer.seal({"event": "session.ended", "uid": f"u{number}", **fields})


#: How the same event looks in the files of common set-ups.
FORMATS = {
    "a text formatter": lambda event: "2026-12-29 INFO security.audit " + line(event),
    "a refused request": lambda event: line(event, "AUDIT_DENIED"),
    "a JSON formatter": lambda event: json.dumps({"levelname": "INFO", "message": line(event)}),
    "a formatter that writes the message twice": lambda event: json.dumps(
        {"message": line(event), "log": {"logger": "security.audit", "original": line(event)}}
    ),
    "a container's log": lambda event: json.dumps(
        {"log": f"INFO {line(event)}\n", "stream": "stderr", "time": "2026-12-29T00:00:00Z"}
    ),
    "a container's log of a JSON formatter": lambda event: json.dumps(
        {"log": json.dumps({"message": line(event)}) + "\n", "stream": "stderr"}
    ),
    "a container runtime's prefix": lambda event: (
        "2026-12-29T00:00:00Z stderr F " + json.dumps({"message": line(event)})
    ),
    "an export with text in it": lambda event: json.dumps(
        {"logName": "x", "entries": [{"textPayload": line(event)}]}
    ),
    "an export with the event in it": lambda event: json.dumps({"jsonPayload": event}),
    "the event on its own": lambda event: json.dumps(event),
    "the event after a time": lambda event: (
        "2026-12-29T00:00:00Z " + json.dumps(event, indent=None)
    ),
    "a prefix with JSON of its own": lambda event: 'INFO {"rid": "{5}"} ' + line(event),
}


@pytest.mark.parametrize("form", FORMATS.values(), ids=FORMATS)
def test_an_event_is_judged_in_every_usual_kind_of_log(form) -> None:
    sealer = AuditSealer(KEY)
    events = [event_of(number, sealer, path='/a "b" \\ {c}\nd é') for number in range(4)]
    lines = [form(event) for event in events]

    assert verify_audit_log(lines, KEY) == AuditLogReport(4, (), (), (), (), 0)
    assert [parse_audit_line(text) for text in lines] == events
    # One that was altered, removed or copied is reported in every one of them.
    altered = form({**events[3], "uid": "someone-else"})
    assert verify_audit_log([*lines[:3], altered], KEY).invalid == (4,)
    assert verify_audit_log([lines[0], *lines[2:]], KEY).gaps == ((2, sealer.chain, 2, 3),)
    assert verify_audit_log([*lines, lines[1]], KEY).replayed == (5,)
    # So is one that was cut short, wherever that is past the first name.
    for cut in (lines[3][:-1], lines[3][:-9], lines[3][: len(lines[3]) - 60]):
        report = verify_audit_log([*lines[:3], cut], KEY)
        assert (report.invalid, report.skipped) == ((4,), 0), cut


@pytest.mark.parametrize(
    "marker",
    ["xAUDIT ", "audit ", "AUDIT: ", "AUDIT  ", "MY_AUDIT_DENIED ", "", '{"a": 1} ', "{} "],
)
@pytest.mark.parametrize("wrapped", [False, True])
def test_a_changed_marker_does_not_hide_an_altered_event(marker: str, wrapped: bool) -> None:
    sealer = AuditSealer(KEY)
    first, last = event_of(1, sealer), event_of(2, sealer)

    def write(event: dict[str, object], after: str = "") -> str:
        text = f"2026-12-29 {marker}{json.dumps(event)}{after}"
        return json.dumps({"message": text}) if wrapped else text

    altered = {**last, "uid": "someone-else"}
    for hidden in (write(altered), write(altered, " x"), write(altered, "}"), write(last, " x")):
        report = verify_audit_log([line(first), hidden], KEY)
        assert (report.invalid, report.verified, report.skipped) == ((2,), 1, 0), hidden
        assert parse_audit_line(hidden) is None or hidden == write(altered)


def test_a_genuine_event_is_verified_whatever_stands_before_it() -> None:
    # The seal covers the event: the rest of the line is not vouched for.
    first, second = sealed_lines(2)

    for changed in ("x" + second, second.replace("AUDIT", "AUDIT_DENIED"), second[6:]):
        report = verify_audit_log([first, changed], KEY)
        assert (report.ok, report.verified) == (True, 2)


def test_two_different_events_in_one_line_are_not_one_of_them() -> None:
    sealer = AuditSealer(KEY)
    first, second = event_of(1, sealer), event_of(2, sealer)
    altered = {**first, "uid": "someone-else"}

    for text in (
        json.dumps({"message": line(first), "original": line(altered)}),
        json.dumps({"message": line(altered), "original": line(first)}),
        json.dumps({"message": line(first), "original": line(second)}),
        json.dumps({"message": line(first), "original": line(first)[:-1]}),
        json.dumps([{"message": line(first)}, {"message": line(second)}]),
        f"{line(altered, 'xAUDIT')} {line(first)}",
        f"{line(altered)} {line(first)}",
        f"{line(first)} {line(first)}",
    ):
        report = verify_audit_log([text], KEY)
        assert (report.invalid, report.verified, report.skipped) == ((1,), 0, 0), text
        assert parse_audit_line(text) is None


@pytest.mark.parametrize(
    "other",
    [
        {"message": "Not Found: /AUDIT {", "status": 404},
        {"message": 'how to MYAUDIT {"a": 1}'},
        {"message": "a chain", "chain": "main", "seq": 5},
        {"mac": "aa:bb:cc:dd:ee:ff", "items": [1, None, True, {"seq": 2}, ["AUDIT"]]},
        {"message": '{"chain": "main"} {"seq": 5}'},
    ],
)
def test_a_json_record_of_another_logger_is_skipped(other: dict[str, object]) -> None:
    first, second = sealed_lines(2)

    for text in (json.dumps(other), "INFO " + json.dumps(other)):
        report = verify_audit_log([first, text, second], KEY)
        assert (report.ok, report.verified, report.skipped) == (True, 2, 1)
        assert parse_audit_line(text) is None


def test_an_unsealed_event_in_a_record_is_reported_as_one() -> None:
    (sealed,) = sealed_lines(1)
    forged = json.dumps({"message": 'AUDIT {"event": "session.ended"}'})

    assert verify_audit_log([sealed, forged], KEY).unsigned == (2,)
    assert parse_audit_line(forged) == {"event": "session.ended"}


def test_a_record_wrapped_too_often_is_not_passed_over() -> None:
    (text,) = sealed_lines(1)

    for wrappings in range(1, 9):
        text = json.dumps({"log": text})
        report = verify_audit_log([text], KEY)
        assert (report.verified, len(report.invalid)) == ((1, 0) if wrappings <= 4 else (0, 1))
        assert report.skipped == 0


def test_long_lines_are_judged_in_proportion_to_their_length() -> None:
    # The first two took about 50 seconds for a megabyte: the time grew with the square.
    size = 1_000_000
    lines = [
        "AUDIT {" * (size // 7),
        'AUDIT {"' * (size // 8),
        '{"' * (size // 2),
        '{"a":' * (size // 5),
        "AUDIT {" + "\\" * size,
        '{"a": [' + ", ".join(['"AUDIT {"'] * (size // 11)) + "]}",
    ]

    started = time.perf_counter()
    report = verify_audit_log(lines, KEY)

    assert time.perf_counter() - started < 20
    assert (report.invalid, report.skipped) == ((2,), 5)


@pytest.mark.parametrize("wrong", [b'AUDIT {"event": "a"}', None, 7])
def test_a_log_that_was_not_opened_as_text_is_refused(wrong: object) -> None:
    # Skipping such lines would call a log that nobody checked intact.
    with pytest.raises(TypeError, match="lines of text"):
        verify_audit_log([wrong], KEY)  # type: ignore[list-item]
    assert parse_audit_line(wrong) is None  # type: ignore[arg-type]


def test_an_event_too_deep_to_write_again_is_altered_and_raises_nothing(monkeypatch) -> None:
    (text,) = sealed_lines(1)
    twice = json.dumps({"message": text, "original": text})

    def too_deep(*args: object, **options: object) -> str:
        raise RecursionError

    monkeypatch.setattr(audit_integrity.json, "dumps", too_deep)
    assert verify_audit_log([text, twice], KEY).invalid == (1, 2)
