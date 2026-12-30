"""Seal audit events so that altered, forged, replayed or missing ones are detectable.

A sealed event carries three extra fields: ``chain`` (a random identifier of the
process that wrote it), ``seq`` (that process's event number, starting at 1) and
``mac`` (HMAC-SHA256 over every other field, ``chain`` and ``seq`` included).
Whoever holds the key can verify a log; whoever can only write to the log
cannot alter an event, add one, or remove one from the middle of a chain
without the verifier noticing.

This module has no framework dependency, so a log pipeline can verify events
without Django.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import warnings
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .exceptions import SessionConfigurationError

SEAL_FIELDS = frozenset({"chain", "seq", "mac"})
MINIMUM_SEAL_KEY_BYTES = 32
_PURPOSE = b"session-armor:audit-seal:v1"
_CHAIN_RE = re.compile(r"[0-9a-f]{32}\Z")
_MAC_RE = re.compile(r"[0-9a-f]{64}\Z")
_MAX_SEQUENCE = 2**53 - 1

# The marker is a word of its own: "MYAUDIT {" is some other line's text.
_MARKER = r"(?<![0-9A-Za-z_])AUDIT(?:_DENIED)? "
_MARKED_OBJECT_RE = re.compile(_MARKER + r"(?=\{)")
_MARKED_LINE_RE = re.compile(r"\s*" + _MARKER + r"\{")
_ENDS_WITH_MARKER_RE = re.compile(_MARKER + r"\Z")
# What starts an audit event, whether or not the rest of it can be read: the
# marker and the opening of a JSON object with a first name. A line of another
# logger that only mentions the marker ("Not Found: /AUDIT {") is not an audit
# event that was cut short. In a JSON record the quote is an escaped one.
_MARKED_NAME_RE = re.compile(_MARKER + r'\{"')
_ESCAPED_MARKED_NAME_RE = re.compile(_MARKER + r'\{\\+"')
_OBJECT_RE = re.compile(r'\{\s*"')
_SEAL_NAME_RES = tuple(re.compile(rf'"{name}\\*"\s*:') for name in sorted(SEAL_FIELDS))
# A container's log can hold a JSON record whose text is another one.
_MOST_WRAPPINGS = 4
# In place of the event of a translation that no longer holds its line.
_WITHOUT_ITS_LINE: dict[str, object] = {}


def _seal_key(key: object) -> bytes:
    if isinstance(key, str):
        encoded = key.encode("utf-8")
    elif isinstance(key, bytes | bytearray):
        encoded = bytes(key)
    else:
        raise SessionConfigurationError("An audit signing key must be bytes or a string.")
    if len(encoded) < MINIMUM_SEAL_KEY_BYTES:
        raise SessionConfigurationError(
            f"An audit signing key must contain at least {MINIMUM_SEAL_KEY_BYTES} bytes."
        )
    # A subkey for this purpose alone, so the same secret used elsewhere never
    # produces an interchangeable MAC.
    return hmac.digest(encoded, _PURPOSE, hashlib.sha256)


def _canonical(entry: Mapping[str, object]) -> bytes:
    document = {name: value for name, value in entry.items() if name != "mac"}
    return json.dumps(
        document, allow_nan=False, ensure_ascii=True, separators=(",", ":"), sort_keys=True
    ).encode("ascii")


class AuditSealer:
    """Number and sign the audit events of one process."""

    def __init__(self, key: bytes | str) -> None:
        self._key = _seal_key(key)
        self._lock = threading.Lock()
        self._pid = os.getpid()
        self._chain = secrets.token_hex(16)
        self._sequence = 0

    @property
    def chain(self) -> str:
        return self._chain

    def next_sequence(self) -> tuple[str, int]:
        """Reserve the next event number. Call it once for each event written."""

        with self._lock:
            if os.getpid() != self._pid:
                # A forked worker must not continue its parent's chain: two
                # processes would issue the same numbers.
                self._pid = os.getpid()
                self._chain = secrets.token_hex(16)
                self._sequence = 0
            self._sequence += 1
            return self._chain, self._sequence

    def seal(
        self, entry: Mapping[str, object], position: tuple[str, int] | None = None
    ) -> dict[str, object]:
        """Return ``entry`` with ``chain``, ``seq`` and ``mac`` added."""

        if SEAL_FIELDS & set(entry):
            raise ValueError("The audit entry already carries seal fields.")
        chain, sequence = self.next_sequence() if position is None else position
        sealed: dict[str, object] = {**entry, "chain": chain, "seq": sequence}
        sealed["mac"] = hmac.digest(self._key, _canonical(sealed), hashlib.sha256).hex()
        return sealed


def _is_sealed(entry: Mapping[str, object]) -> bool:
    sequence = entry.get("seq")
    chain = entry.get("chain")
    mac = entry.get("mac")
    return (
        isinstance(chain, str)
        and _CHAIN_RE.fullmatch(chain) is not None
        and isinstance(sequence, int)
        and not isinstance(sequence, bool)
        and 1 <= sequence <= _MAX_SEQUENCE
        and isinstance(mac, str)
        and _MAC_RE.fullmatch(mac) is not None
    )


def verify_audit_entry(entry: Mapping[str, object], key: bytes | str) -> bool:
    """Return whether a parsed audit event carries a valid seal for ``key``."""

    return _verify(entry, _seal_key(key))


def _verify(entry: Mapping[str, object], derived: bytes) -> bool:
    if not isinstance(entry, Mapping) or not _is_sealed(entry):
        return False
    try:
        expected = hmac.digest(derived, _canonical(entry), hashlib.sha256).hex()
    except (TypeError, ValueError, RecursionError):
        return False
    return hmac.compare_digest(expected, str(entry["mac"]))


def _no_repeated_names(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """A JSON object as a dict, refusing a name that is given twice.

    A parser keeps one of the two values, and not every parser the same one:
    a line could then verify here and read differently elsewhere.
    """

    document: dict[str, object] = {}
    for name, value in pairs:
        if name in document:
            raise ValueError("An audit event names a field twice.")
        document[name] = value
    return document


_DECODER = json.JSONDecoder(object_pairs_hook=_no_repeated_names)


def _object_at(text: str, start: int) -> dict[str, object] | None:
    """The JSON object from ``start`` to the end of ``text``, or ``None``."""

    try:
        document, end = _DECODER.raw_decode(text, start)
    except (ValueError, RecursionError):
        return None
    return document if isinstance(document, dict) and not text[end:].strip() else None


def _names_the_seal(text: str) -> bool:
    return all(name.search(text) is not None for name in _SEAL_NAME_RES)


def _events(text: str, wrappings: int = _MOST_WRAPPINGS) -> list[dict[str, object] | None]:
    """The audit events in a line. ``None`` stands for one that cannot be read.

    An event is known by the marker before it or by its three seal fields: the
    seal does not cover the marker, so a changed marker must not hide an
    altered event.
    """

    opening = _OBJECT_RE.search(text)
    record = _object_at(text, opening.start()) if opening is not None and wrappings else None
    if opening is not None and record is not None:
        if _ENDS_WITH_MARKER_RE.search(text, 0, opening.start()) is not None:
            return [record]
        return _events_in(record, wrappings - 1)
    marker = _MARKED_OBJECT_RE.search(text)
    if marker is not None:
        # Something with a "{" of its own stands before the marker.
        event = _object_at(text, marker.end())
        if event is not None:
            return [None if _names_the_seal(text[: marker.start()]) else event]
    if (
        _MARKED_NAME_RE.search(text) is not None
        or (opening is not None and _ESCAPED_MARKED_NAME_RE.search(text, opening.end()) is not None)
        or _names_the_seal(text)
    ):
        return [None]
    return []


def _field(record: dict[str, object], *path: str) -> object:
    """A field, nested or with dots in its name, as a search returns it."""

    value: object = record.get(".".join(path))
    if value is None:
        value = record
        for name in path:
            value = value.get(name) if isinstance(value, dict) else None
    return value[0] if isinstance(value, list) and len(value) == 1 else value


def _translation(record: dict[str, object]) -> tuple[bool, object]:
    """Whether a record passes for an audit event that ``session_armor.siem``
    translated, and the audit line it holds.

    The formatters write any other text on the logger as a record too: an OCSF
    Base Event or Application Error, and an ECS event of no category. Those
    have no name of an audit event.
    """

    if _field(record, "metadata", "product", "name") == "SessionArmor":
        name = _field(record, "metadata", "event_code")
        plain = _field(record, "class_uid") in (0, 6008)
        return name is not None or not plain, _field(record, "raw_data")
    if _field(record, "event", "module") == "session_armor":
        name, category = _field(record, "event", "action"), _field(record, "event", "category")
        return name is not None or category is not None, _field(record, "event", "original")
    return False, None


def _events_in(record: dict[str, object], wrappings: int) -> list[dict[str, object] | None]:
    """The events in a JSON record: objects with a seal, and text that holds a line."""

    events: list[dict[str, object] | None] = []
    translated = False
    waiting: list[object] = [record]
    while waiting:
        value = waiting.pop()
        if isinstance(value, str):
            events.extend(_events(value, wrappings))
        elif isinstance(value, list):
            waiting.extend(value)
        elif isinstance(value, dict):
            passes, line = _translation(value)
            original = _events(line, wrappings) if isinstance(line, str) else []
            translated = translated or passes
            if value.keys() >= SEAL_FIELDS:
                events.append(value)
            elif original:
                # The fields around the line repeat what a client sent, such
                # as its path, and that can look like an audit event. Only
                # "message" is ours alone: a line there is a second event.
                events.extend(original)
                message = value.get("message")
                if isinstance(message, str) and _MARKED_LINE_RE.match(message):
                    events.extend(_events(message, wrappings))
            else:
                waiting.extend(value.values())
    if translated and not events:
        # Nothing vouches for a translation whose line is gone.
        return [_WITHOUT_ITS_LINE]
    return events


def _read(line: str) -> tuple[bool, dict[str, object] | None]:
    """Whether a line is an audit line, and its event if that can be read."""

    events = _events(line)
    if not events:
        return False, None
    first = events[0]
    if first is None or None in events:
        return True, None
    if len(events) > 1:
        # Some formatters write the message twice. Two different events in one
        # line are as ambiguous as a field that is named twice.
        try:
            if len({json.dumps(event, sort_keys=True) for event in events}) > 1:
                return True, None
        except RecursionError:
            return True, None
    return True, first


def parse_audit_line(line: str) -> dict[str, object] | None:
    """Return the event in a log line written by SessionArmor, or ``None``.

    The line may carry anything a log formatter put before ``AUDIT`` or
    ``AUDIT_DENIED``; the event is the JSON object that ends the line. A sealed
    event is also found with no marker, or with a changed one, before it, and
    both are found in a line that is a JSON record, in any of its values: what
    a JSON log formatter, a container's log or an export of a logging service
    writes.

    ``None`` also for an event that cannot be read: one that is cut short, is
    not JSON, names a field twice at any depth, or shares its line with a
    different event.
    """

    event = _read(line)[1] if isinstance(line, str) else None
    return None if event is _WITHOUT_ITS_LINE else event


@dataclass(frozen=True, slots=True)
class AuditLogReport:
    """What verifying a sequence of log lines found. Line numbers start at 1."""

    verified: int
    #: Lines whose seal is malformed or does not verify, and audit lines whose
    #: event cannot be read (cut short, a field named twice, or two different
    #: events in one line): altered or forged.
    invalid: tuple[int, ...]
    #: Audit lines with no seal at all, and OCSF or ECS events of
    #: ``session_armor.siem`` that do not hold the line they were made from.
    unsigned: tuple[int, ...]
    #: ``(line, chain, expected seq, found seq)``: events missing before a line.
    gaps: tuple[tuple[int, str, int, int], ...]
    #: Lines whose number was already seen in their chain: copied or reordered.
    replayed: tuple[int, ...]
    #: Lines with neither the marker of an audit event nor the seal fields of
    #: one. They were ignored.
    skipped: int

    def __bool__(self) -> bool:
        warnings.warn(
            "An AuditLogReport used as a boolean is true even when events were altered or "
            "are missing; test report.ok instead. SessionArmor 2.0 will raise TypeError.",
            FutureWarning,
            stacklevel=2,
        )
        return True

    @property
    def ok(self) -> bool:
        return not (self.invalid or self.unsigned or self.gaps or self.replayed)


def verify_audit_log(
    lines: Iterable[str], key: bytes | str, *, chains_start_at_one: bool = False
) -> AuditLogReport:
    """Verify log lines in the order they were written.

    Every chain's numbers must rise by one. A log that begins mid-chain (after
    rotation) is accepted from whatever number it starts with, unless
    ``chains_start_at_one`` is set. The end of a chain cannot be proven: events
    removed after the last one present, and a chain removed whole, leave no
    trace here. ``ok`` says that nothing wrong was found: check ``verified``
    as well, which is 0 for the wrong file.

    A line that is not text raises ``TypeError``: open the log in text mode.
    """

    # An unusable key is refused before any line is read.
    derived = _seal_key(key)
    verified = 0
    skipped = 0
    invalid: list[int] = []
    unsigned: list[int] = []
    gaps: list[tuple[int, str, int, int]] = []
    replayed: list[int] = []
    last_seen: dict[str, int] = {}
    for number, line in enumerate(lines, start=1):
        if not isinstance(line, str):
            raise TypeError("An audit log is verified as lines of text.")
        found, event = _read(line)
        if not found:
            skipped += 1
            continue
        if event is None:
            # An audit line that cannot be read is not some other line.
            invalid.append(number)
            continue
        if not SEAL_FIELDS & set(event):
            unsigned.append(number)
            continue
        if not _verify(event, derived):
            invalid.append(number)
            continue
        chain = str(event["chain"])
        sequence = int(str(event["seq"]))
        previous = last_seen.get(chain)
        if previous is None:
            if chains_start_at_one and sequence != 1:
                gaps.append((number, chain, 1, sequence))
        elif sequence <= previous:
            replayed.append(number)
            continue
        elif sequence != previous + 1:
            gaps.append((number, chain, previous + 1, sequence))
        last_seen[chain] = sequence
        verified += 1
    return AuditLogReport(
        verified=verified,
        invalid=tuple(invalid),
        unsigned=tuple(unsigned),
        gaps=tuple(gaps),
        replayed=tuple(replayed),
        skipped=skipped,
    )
