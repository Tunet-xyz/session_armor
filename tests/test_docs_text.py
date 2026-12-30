"""The links and the names in the documentation lead somewhere."""

from __future__ import annotations

import pkgutil
import re
import sys
from functools import lru_cache
from pathlib import Path

import pytest

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[1]
README, DOCS = ROOT / "README.md", ROOT / "docs"
HERE = "https://github.com/Tunet-xyz/session_armor/blob/main/"
DOCUMENTS = sorted(
    {path for part in (".", "docs", "mcp", "examples/*") for path in ROOT.glob(f"{part}/*.md")}
    - {ROOT / "CLAUDE.md"}
)


def prose(document: Path) -> str:
    """The text of a document without its blocks of code."""

    return re.sub(r"(?ms)^```.*?^```", "", document.read_text(encoding="utf-8"))


def links(document: Path) -> list[str]:
    """What a document links to, except other sites."""

    found = re.findall(r"\]\(([^)\s]+)\)", prose(document))
    return [link for link in found if link.startswith(HERE) or not re.match(r"\w+:", link)]


@lru_cache
def headings(document: Path) -> set[str]:
    """The anchors that GitHub gives to the headings of a document."""

    found: list[str] = []
    for heading in re.findall(r"(?m)^#{1,6} +(.*?) *$", prose(document)):
        text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).lower()
        slug = re.sub(r"[^\w\- ]", "", text).replace(" ", "-")
        # The second one of a name is numbered.
        again = sum(
            re.fullmatch(rf"{re.escape(slug)}(-\d+)?", other) is not None for other in found
        )
        found.append(f"{slug}-{again}" if again else slug)
    return set(found)


@pytest.mark.parametrize("document", DOCUMENTS, ids=lambda path: path.name)
def test_each_link_leads_to_a_file_and_a_heading(document: Path) -> None:
    lost = []
    for link in links(document):
        base = ROOT if link.startswith(HERE) else document.parent
        path, _, anchor = link.removeprefix(HERE).partition("#")
        target = (base / path).resolve() if path else document
        if not target.exists() or (anchor and anchor not in headings(target)):
            lost.append(link)

    assert lost == []


def test_the_readme_can_be_read_on_pypi() -> None:
    # Only GitHub knows the file that such a link is relative to.
    assert [link for link in links(README) if not link.startswith((HERE, "#"))] == []


def test_what_the_text_calls_by_name_is_there() -> None:
    files = [path for kind in ("*.py", "*.json") for path in (ROOT / "src").rglob(kind)]
    source = "".join(path.read_text(encoding="utf-8") for path in files)
    unknown = {}
    # That guide names the fields of an event, which test_siem_docs.py compares.
    for document in set(DOCUMENTS) - {DOCS / "siem.md"}:
        for name in re.findall(r"`(session_armor(?:\.[\w-]+)+)", prose(document)):
            # A logger, a check or a format has such a name too.
            if not (is_importable(name) or re.search(rf'"{re.escape(name)}["\s]', source)):
                unknown[name] = document.name

    assert unknown == {}


def is_importable(name: str) -> bool:
    try:
        pkgutil.resolve_name(name)
    except (AttributeError, ImportError, ValueError):
        return False
    return True


def test_what_the_text_installs_can_be_installed() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    named = {
        extra
        for document in DOCUMENTS
        for extras in re.findall(r"SessionArmor\[([^\]]+)\]", document.read_text(encoding="utf-8"))
        for extra in extras.split(",")
    }

    assert named and named <= set(project["optional-dependencies"])
