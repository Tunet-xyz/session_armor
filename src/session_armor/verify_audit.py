"""Verify sealed SessionArmor audit logs from the command line.

    python -m session_armor.verify_audit audit.log.1 audit.log

The key is read from the environment variable SESSION_ARMOR_AUDIT_SIGNING_KEY
(or the one named by --key-env), or from a file (--key-file). It is never
taken from the command line, where other users of the host could read it.

Exit status: 0 when every audit line verifies, 1 when a line is altered,
forged, unsigned, replayed or missing, 2 when the logs could not be checked.
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import sys
from collections.abc import Iterator, Sequence
from typing import TextIO

from .audit_integrity import AuditLogReport, verify_audit_log
from .exceptions import SessionConfigurationError

DEFAULT_KEY_ENV = "SESSION_ARMOR_AUDIT_SIGNING_KEY"
MAX_KEY_FILE_BYTES = 4_096
# A report lists every finding; a log edited wholesale should not print millions.
MAX_LISTED_FINDINGS = 50


class _Unusable(Exception):
    """The logs could not be checked at all (exit status 2)."""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m session_armor.verify_audit",
        description="Verify sealed SessionArmor audit logs.",
        epilog=(
            "Give rotated files oldest first. Exit status: 0 verified, 1 tampering or "
            "missing events found, 2 the logs could not be checked."
        ),
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="log files in order; - is stdin")
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--key-env",
        default=DEFAULT_KEY_ENV,
        metavar="NAME",
        help=f"environment variable holding the signing key (default {DEFAULT_KEY_ENV})",
    )
    source.add_argument("--key-file", metavar="PATH", help="file holding the signing key")
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="require every chain to begin at event 1 (the logs are complete, not rotated)",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    return parser


def _key(arguments: argparse.Namespace) -> bytes:
    if arguments.key_file is not None:
        try:
            with open(arguments.key_file, "rb") as handle:
                data = handle.read(MAX_KEY_FILE_BYTES + 1)
        except OSError as error:
            raise _Unusable(f"the key file could not be read ({type(error).__name__})") from None
        if len(data) > MAX_KEY_FILE_BYTES:
            raise _Unusable("the key file is too large to be a signing key")
        # An editor's trailing newline is not part of the key.
        return data.rstrip(b"\r\n")
    value = os.environ.get(arguments.key_env)
    if not value:
        raise _Unusable(f"no signing key: set {arguments.key_env} or pass --key-file")
    return value.encode("utf-8")


def _lines(files: Sequence[str], counts: list[int], stdin: TextIO) -> Iterator[str]:
    """Yield every line of every file, recording each file's last line number."""

    total = 0
    for name in files:
        try:
            handle = (
                stdin
                if name == "-"
                else open(name, encoding="utf-8", errors="replace", newline="\n")  # noqa: SIM115
            )
        except OSError as error:
            raise _Unusable(f"{name} could not be read ({type(error).__name__})") from None
        try:
            for line in handle:
                total += 1
                yield line
        except OSError as error:
            raise _Unusable(f"{name} could not be read ({type(error).__name__})") from None
        finally:
            if handle is not stdin:
                handle.close()
        counts.append(total)


def _findings(
    report: AuditLogReport, files: Sequence[str], counts: Sequence[int]
) -> list[dict[str, object]]:
    def place(line: int) -> dict[str, object]:
        # counts[i] is the number of lines read up to the end of files[i].
        index = bisect.bisect_left(counts, line)
        return {"file": files[index], "line": line - (counts[index - 1] if index else 0)}

    found: list[tuple[int, dict[str, object]]] = []
    for kind, lines in (
        ("invalid", report.invalid),
        ("unsigned", report.unsigned),
        ("replayed", report.replayed),
    ):
        found.extend((line, {"kind": kind, **place(line)}) for line in lines)
    for line, chain, expected, actual in report.gaps:
        found.append(
            (
                line,
                {
                    "kind": "gap",
                    **place(line),
                    "chain": chain,
                    "expected_seq": expected,
                    "found_seq": actual,
                    "missing": actual - expected,
                },
            )
        )
    found.sort(key=lambda item: item[0])
    return [finding for _line, finding in found]


_MEANING = {
    "invalid": "altered or forged (the seal does not verify, or the event cannot be read)",
    "unsigned": "audit line with no seal",
    "replayed": "copied or reordered (its number was already used)",
}


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    try:
        arguments = _parser().parse_args(argv)
    except SystemExit as stop:
        return 0 if stop.code == 0 else 2
    files = list(arguments.files)
    if files.count("-") > 1:
        print("error: stdin (-) can be read only once", file=err)
        return 2
    counts: list[int] = []
    try:
        report = verify_audit_log(
            _lines(files, counts, sys.stdin if stdin is None else stdin),
            _key(arguments),
            chains_start_at_one=arguments.from_start,
        )
    except _Unusable as error:
        print(f"error: {error}", file=err)
        return 2
    except SessionConfigurationError as error:
        print(f"error: {error}", file=err)
        return 2
    findings = _findings(report, files, counts)
    if not report.ok:
        status = 1
    elif report.verified == 0:
        # Nothing was verified, so nothing was shown to be intact.
        status = 2
    else:
        status = 0
    if arguments.json:
        json.dump(
            {
                "ok": status == 0,
                "verified": report.verified,
                "skipped": report.skipped,
                "findings": findings,
            },
            out,
            indent=2,
        )
        out.write("\n")
        return status
    print(
        f"{report.verified} sealed event(s) verified, {report.skipped} other line(s) ignored, "
        f"{len(findings)} finding(s).",
        file=out,
    )
    for finding in findings[:MAX_LISTED_FINDINGS]:
        where = f"{finding['file']}:{finding['line']}"
        if finding["kind"] == "gap":
            print(
                f"{where}: {finding['missing']} event(s) missing before this line "
                f"(chain {str(finding['chain'])[:8]}, expected {finding['expected_seq']}, "
                f"found {finding['found_seq']})",
                file=out,
            )
        else:
            print(f"{where}: {_MEANING[str(finding['kind'])]}", file=out)
    if len(findings) > MAX_LISTED_FINDINGS:
        print(f"... and {len(findings) - MAX_LISTED_FINDINGS} more (use --json).", file=out)
    if status == 2:
        print("error: no sealed audit event was found, so nothing was verified", file=err)
    return status


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
