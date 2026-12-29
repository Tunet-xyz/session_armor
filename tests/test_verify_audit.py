"""python -m session_armor.verify_audit: exit status and report for sealed logs."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from session_armor import AuditSealer
from session_armor.verify_audit import DEFAULT_KEY_ENV, MAX_LISTED_FINDINGS, main

KEY = "k" * 32


def sealed(count: int, sealer: AuditSealer | None = None) -> list[str]:
    sealer = sealer or AuditSealer(KEY)
    return [
        "2026-01-01 AUDIT " + json.dumps(sealer.seal({"event": "request.completed", "n": index}))
        for index in range(count)
    ]


def write(path: Path, lines: list[str]) -> str:
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return str(path)


def run(*argv: str, stdin: str = "") -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    status = main(list(argv), stdin=io.StringIO(stdin), stdout=out, stderr=err)
    return status, out.getvalue(), err.getvalue()


@pytest.fixture(autouse=True)
def key_in_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DEFAULT_KEY_ENV, KEY)


def test_an_intact_log_exits_zero(tmp_path: Path) -> None:
    log = write(tmp_path / "audit.log", ["server started", *sealed(3)])

    status, out, err = run(log)

    assert (status, err) == (0, "")
    assert out == "3 sealed event(s) verified, 1 other line(s) ignored, 0 finding(s).\n"


def test_tampering_exits_one_and_names_file_and_line(tmp_path: Path) -> None:
    lines = sealed(6)
    chain = json.loads(lines[0].split("AUDIT ", 1)[1])["chain"]
    log = write(
        tmp_path / "audit.log",
        [
            lines[0],
            lines[1].replace('"n": 1', '"n": 9'),
            lines[2],
            lines[2],
            'x AUDIT_DENIED {"event": "forged"}',
            lines[5],
        ],
    )

    status, out, _err = run(log)

    assert status == 1
    assert out.splitlines() == [
        "3 sealed event(s) verified, 0 other line(s) ignored, 5 finding(s).",
        f"{log}:2: altered or forged (the seal does not verify, or the event cannot be read)",
        f"{log}:3: 1 event(s) missing before this line (chain {chain[:8]}, expected 2, found 3)",
        f"{log}:4: copied or reordered (its number was already used)",
        f"{log}:5: audit line with no seal",
        f"{log}:6: 2 event(s) missing before this line (chain {chain[:8]}, expected 4, found 6)",
    ]


def test_a_log_written_by_a_json_formatter_is_verified(tmp_path: Path) -> None:
    records = [json.dumps({"levelname": "INFO", "message": text}) for text in sealed(3)]
    other = json.dumps({"levelname": "INFO", "message": "server started"})
    log = write(tmp_path / "app.log", [other, *records])

    assert run(log)[:2] == (
        0,
        "3 sealed event(s) verified, 1 other line(s) ignored, 0 finding(s).\n",
    )

    altered = records[2].replace("request.completed", "request.denied")
    status, out, _err = run(write(tmp_path / "app.log", [other, *records[:2], altered]))
    assert status == 1
    assert out.splitlines()[1:] == [
        f"{log}:4: altered or forged (the seal does not verify, or the event cannot be read)"
    ]


def test_rotated_files_are_one_stream_with_per_file_line_numbers(tmp_path: Path) -> None:
    lines = sealed(5)
    old = write(tmp_path / "audit.log.1", lines[:2])
    empty = write(tmp_path / "audit.log.0", [])
    new = write(tmp_path / "audit.log", [lines[2], lines[4]])

    assert run(old, empty, write(tmp_path / "ok.log", lines[2:]))[0] == 0
    status, out, _err = run("--json", old, empty, new)

    report = json.loads(out)
    assert status == 1
    assert report["ok"] is False and report["verified"] == 4
    assert report["findings"] == [
        {
            "kind": "gap",
            "file": new,
            "line": 2,
            "chain": json.loads(lines[0].split("AUDIT ", 1)[1])["chain"],
            "expected_seq": 4,
            "found_seq": 5,
            "missing": 1,
        }
    ]


def test_from_start_requires_every_chain_to_begin_at_one(tmp_path: Path) -> None:
    log = write(tmp_path / "audit.log", sealed(4)[2:])

    assert run(log)[0] == 0
    status, out, _err = run("--from-start", log)
    assert status == 1
    assert "2 event(s) missing before this line" in out


def test_stdin_is_read_for_a_dash() -> None:
    status, out, _err = run("--json", "-", stdin="\n".join(sealed(2)) + "\n")

    assert status == 0
    assert json.loads(out) == {"ok": True, "verified": 2, "skipped": 0, "findings": []}
    assert run("-", "-")[::2] == (2, "error: stdin (-) can be read only once\n")


def test_the_key_comes_from_a_named_variable_or_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = write(tmp_path / "audit.log", sealed(2))
    monkeypatch.delenv(DEFAULT_KEY_ENV)
    monkeypatch.setenv("OTHER_KEY", KEY)
    key_file = tmp_path / "audit.key"
    key_file.write_bytes(KEY.encode() + b"\r\n")

    assert run("--key-env", "OTHER_KEY", log)[0] == 0
    assert run("--key-file", str(key_file), log)[0] == 0
    status, out, err = run(log)
    assert (status, out) == (2, "")
    assert err == f"error: no signing key: set {DEFAULT_KEY_ENV} or pass --key-file\n"


def test_the_wrong_key_fails_every_line_and_is_never_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = write(tmp_path / "audit.log", sealed(2))
    monkeypatch.setenv(DEFAULT_KEY_ENV, "wrong-key-" + "w" * 32)

    status, out, err = run(log)

    assert status == 1
    assert "wrong-key" not in out + err


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--key-file", "{tmp}/missing.key", "{log}"], "the key file could not be read"),
        (["--key-file", "{tmp}/big.key", "{log}"], "the key file is too large"),
        (["--key-file", "{tmp}/short.key", "{log}"], "at least 32 bytes"),
        (["{tmp}/missing.log"], "missing.log could not be read (FileNotFoundError)"),
        (["{tmp}"], "could not be read"),
    ],
)
def test_logs_that_cannot_be_checked_exit_two(
    tmp_path: Path, argv: list[str], message: str
) -> None:
    log = write(tmp_path / "audit.log", sealed(1))
    (tmp_path / "big.key").write_bytes(b"k" * 5_000)
    (tmp_path / "short.key").write_bytes(b"short-secret-value")

    status, out, err = run(*(item.format(tmp=tmp_path, log=log) for item in argv))

    assert (status, out) == (2, "")
    assert message in err
    assert "short-secret-value" not in err


def test_a_log_with_no_sealed_event_is_not_reported_as_verified(tmp_path: Path) -> None:
    log = write(tmp_path / "app.log", ["server started", "request handled"])

    status, out, err = run(log)

    assert status == 2
    assert out == "0 sealed event(s) verified, 2 other line(s) ignored, 0 finding(s).\n"
    assert "nothing was verified" in err
    assert json.loads(run("--json", log)[1])["ok"] is False


def test_unsigned_audit_lines_alone_are_a_finding(tmp_path: Path) -> None:
    log = write(tmp_path / "audit.log", ['AUDIT {"event": "request.completed"}'])

    assert run(log)[0] == 1


def test_a_long_list_of_findings_is_cut_short(tmp_path: Path) -> None:
    log = write(tmp_path / "audit.log", ['AUDIT {"event": "x"}'] * (MAX_LISTED_FINDINGS + 5))

    status, out, _err = run(log)

    assert status == 1
    assert len(out.splitlines()) == MAX_LISTED_FINDINGS + 2
    assert out.splitlines()[-1] == "... and 5 more (use --json)."


def test_usage_errors_exit_two_and_help_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert main(["--key-env", "A", "--key-file", "b", "x.log"]) == 2
    assert main(["--help"]) == 0
    assert "Verify sealed SessionArmor audit logs." in capsys.readouterr().out


def test_bytes_that_are_not_utf8_do_not_stop_the_check(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.write_bytes(b"\xff\xfe binary noise\n" + (sealed(1)[0] + "\n").encode())

    assert run(str(path))[0] == 0


def test_the_module_runs_as_a_command_without_django(tmp_path: Path) -> None:
    log = write(tmp_path / "audit.log", sealed(2))
    tampered = write(tmp_path / "bad.log", [sealed(1)[0].replace('"n": 0', '"n": 1')])
    environment = {**os.environ, DEFAULT_KEY_ENV: KEY}

    def command(path: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            [sys.executable, "-m", "session_armor.verify_audit", path],
            capture_output=True,
            text=True,
            timeout=60,
            env=environment,
            check=False,
        )

    good, bad = command(log), command(tampered)

    assert (good.returncode, good.stderr) == (0, "")
    assert good.stdout.startswith("2 sealed event(s) verified")
    assert bad.returncode == 1
    assert "altered or forged" in bad.stdout
