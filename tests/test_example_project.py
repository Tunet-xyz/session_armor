"""The example project under examples/notes runs, and its own tests pass."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "notes"


def _run(*arguments: str) -> subprocess.CompletedProcess[str]:
    environment = {
        name: value for name, value in os.environ.items() if name != "DJANGO_SETTINGS_MODULE"
    }
    return subprocess.run(  # noqa: S603
        [sys.executable, "manage.py", *arguments],
        cwd=EXAMPLE,
        env=environment,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def test_the_example_project_passes_its_own_tests() -> None:
    access_gate = pytest.importorskip("access_gate")
    try:
        import access_gate.testing  # noqa: F401
    except ImportError:
        pytest.skip("the example needs AccessGate 1.2 or later")
    if not hasattr(access_gate, "SESSION_ASSURANCE_SCHEMA"):
        pytest.skip("the example needs AccessGate 1.2 or later")

    result = _run("test", "--noinput")

    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stderr


def test_the_example_settings_pass_the_system_checks() -> None:
    pytest.importorskip("access_gate")

    result = _run("check")

    assert result.returncode == 0, result.stdout + result.stderr


def test_the_example_migration_matches_its_models() -> None:
    pytest.importorskip("access_gate")

    result = _run("makemigrations", "--check", "--dry-run")

    assert result.returncode == 0, result.stdout + result.stderr
