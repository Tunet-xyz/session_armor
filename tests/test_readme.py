"""What the readme lists is what the package has.

Many people read nothing else before they configure it, and each new feature
adds a line to one of its long lists, or forgets to.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from django.conf import settings
from django.contrib.auth.models import User
from django.core.checks import run_checks
from django.test import Client, override_settings

from tests.test_mcp_tools import REFERENCE

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
QUICK_START = README.split("```python\n# settings.py\n", 1)[1].split("```", 1)[0]


def quick_start(key: str) -> dict[str, object]:
    """The settings of the quick start as Python reads them, in a project with this key."""

    found: dict[str, object] = {"SECRET_KEY": key}
    authentication = "'django.contrib.auth.middleware.AuthenticationMiddleware',"
    exec(QUICK_START.replace("# ... your auth middleware ...", authentication), found)
    return {name: value for name, value in found.items() if name.isupper()}


def test_each_setting_is_shown_with_its_default() -> None:
    shown = quick_start("SECRET_KEY")
    del shown["SECRET_KEY"], shown["SESSION_ENGINE"], shown["MIDDLEWARE"]

    assert set(shown) | {"SESSION_ARMOR_AUDIT_SIGNING_KEY"} == set(REFERENCE["settings"])
    assert "\nSESSION_ARMOR_AUDIT_SIGNING_KEY = " in README  # In a section of its own.
    for name, value in shown.items():
        assert json.loads(json.dumps(value)) == REFERENCE["settings"][name]["default"], name


@pytest.mark.django_db
def test_a_project_can_start_with_a_copy_of_the_quick_start() -> None:
    user = User.objects.create_user("alice", password="a long password")
    copied = quick_start(settings.SECRET_KEY)
    with override_settings(ROOT_URLCONF="tests.lifecycle_urls", **copied):
        found = [message.id for message in run_checks()]
        browser = Client(REMOTE_ADDR="203.0.113.5")
        browser.force_login(user)
        answer = browser.get("/me/")

    assert [each for each in found if each and each.startswith("session_armor")] == []
    assert answer.status_code == 200 and answer.json()["reason"] == "validated"


def test_each_check_is_listed() -> None:
    assert set(re.findall(r"session_armor\.[EW]\d{3}", README)) == set(REFERENCE["system-checks"])


def test_each_audit_event_is_named() -> None:
    source = "".join(
        path.read_text(encoding="utf-8") for path in (ROOT / "src" / "session_armor").rglob("*.py")
    )
    events = set(re.findall(r'"(session\.[a-z_]+)"', source))

    assert "session.connection_closed" in events
    assert events - set(re.findall(r"`(session\.[a-z_]+)`", README)) == set()


@pytest.mark.parametrize("index", ["README.md", "docs/README.md"])
def test_each_guide_is_linked(index: str) -> None:
    links = re.findall(r"\]\(([^)#]+\.md)", (ROOT / index).read_text(encoding="utf-8"))
    guides = {path.name for path in (ROOT / "docs").glob("*.md")} - {"README.md"}

    assert guides - {Path(link).name for link in links} == set()
