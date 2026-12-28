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
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .exceptions import SessionConfigurationError

SEAL_FIELDS = frozenset({"chain", "seq", "mac"})
MINIMUM_SEAL_KEY_BYTES = 32
_PURPOSE = b"session-armor:audit-seal:v1"
_CHAIN_RE = re.compile(r"[0-9a-f]{32}\Z")
_MAC_RE = re.compile(r"[0-9a-f]{64}\Z")
# The marker is a word of its own: "MYAUDIT {" is some other line's text.
_LINE_RE = re.compile(r"(?<![0-9A-Za-z_])AUDIT(?:_DENIED)? (\{.*\})\s*\Z", re.DOTALL)
# What starts an audit event, whether or not the rest of the line can be read:
# the marker and the opening of a JSON object with a first name. A line of
# another logger that only mentions the marker ("Not Found: /AUDIT {") is not
# an audit event that was cut short.
_MARKER_RE = re.compile(r'(?<![0-9A-Za-z_])AUDIT(?:_DENIED)? \{"')
_MAX_SEQUENCE = 2**53 - 1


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
    except (TypeError, ValueError):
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


def parse_audit_line(line: str) -> dict[str, object] | None:
    """Return the event in a log line written by SessionArmor, or ``None``.

    The line may carry anything a log formatter put before ``AUDIT`` or
    ``AUDIT_DENIED``; the event is the JSON object that ends the line.
    ``None`` also for an event that cannot be read: one that is cut short, is
    not JSON, or names a field twice at any depth.
    """

    if not isinstance(line, str):
        return None
    match = _LINE_RE.search(line)
    if match is None:
        return None
    try:
        event = json.loads(match.group(1), object_pairs_hook=_no_repeated_names)
    except (ValueError, RecursionError):
        return None
    return event if isinstance(event, dict) else None


@dataclass(frozen=True, slots=True)
class AuditLogReport:
    """What verifying a sequence of log lines found. Line numbers start at 1."""

    verified: int
    #: Lines whose seal is malformed or does not verify, and audit lines whose
    #: event cannot be read (cut short, or a field named twice): altered or forged.
    invalid: tuple[int, ...]
    #: Audit lines with no seal at all.
    unsigned: tuple[int, ...]
    #: ``(line, chain, expected seq, found seq)``: events missing before a line.
    gaps: tuple[tuple[int, str, int, int], ...]
    #: Lines whose number was already seen in their chain: copied or reordered.
    replayed: tuple[int, ...]
    #: Lines that are not SessionArmor audit lines, and were ignored.
    skipped: int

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
    trace here.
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
        event = parse_audit_line(line)
        if event is None:
            if isinstance(line, str) and _MARKER_RE.search(line) is not None:
                # An audit line that cannot be read is not some other line.
                invalid.append(number)
            else:
                skipped += 1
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
