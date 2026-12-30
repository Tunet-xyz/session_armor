"""The examples in the documentation fit the package.

Each example becomes a module, with its code on the lines that it has in its
document, and imports what it uses of the examples before it. So mypy knows the
package's classes in it, and a method that was renamed, an argument that is gone
or a name that has moved is reported with the line of the document. What an
example leaves to the reader (``user``, ``Document``) can be anything.
"""

from __future__ import annotations

import ast
import builtins
import importlib
import os
import pkgutil
import re
import subprocess
import sys
import textwrap
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

import pytest

import session_armor as package

ROOT = Path(__file__).resolve().parents[1]
DOCUMENTS = [
    *sorted(ROOT.glob("*.md")),
    *sorted((ROOT / "docs").glob("*.md")),
    *sorted((ROOT / "mcp").glob("*.md")),
    *sorted((ROOT / "examples").glob("*/*.md")),
]
EXAMPLE = re.compile(r"(?ms)^( *)```python\n(.*?)^\1```")
# Names of other packages that examples use.
ELSEWHERE = {
    "access_gate": "AuthorizationEngine RolePolicy SessionAssurancePolicy TenantBoundaryPolicy",
    "django.apps": "AppConfig",
    "django.contrib.auth": "update_session_auth_hash",
    "django.contrib.auth.forms": "PasswordChangeForm",
    "django.contrib.auth.signals": "user_logged_in user_logged_out",
    "django.contrib.auth.views": "redirect_to_login",
    "django.core.exceptions": "PermissionDenied",
    "django.http": "HttpRequest HttpResponse JsonResponse",
    "django.shortcuts": "redirect render",
    "django.views.decorators.http": "require_POST",
    "fastapi": "Depends FastAPI HTTPException Request WebSocket",
    "flask": "Flask abort",
    "functools": "wraps",
    "sqlalchemy": "select",
    "urllib.parse": "quote",
    "": "asyncio json logging os re signal",
}
MYPY = """\
[mypy]
ignore_missing_imports = True
check_untyped_defs = True
allow_redefinition = True
disable_error_code = name-defined, top-level-await, empty-body, var-annotated
plugins = mypy_django_plugin.main
[mypy.plugins.django-stubs]
django_settings_module = tests.settings
"""
try:
    from access_gate import session_challenge  # noqa: F401
except ImportError:
    # The guides show what AccessGate 1.3 takes, which the types of an older one do not.
    MYPY += "[mypy-access_gate.*]\nfollow_imports = skip\n"


class Example(NamedTuple):
    document: str
    line: int  # Of its first line.
    source: str

    def at(self, line: int | None) -> str:
        return f"{self.document}:{self.line + (line or 1) - 1}"


def examples(documents: Iterable[Path], root: Path = ROOT) -> Iterator[Example]:
    for path in documents:
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(root).as_posix()
        for found in EXAMPLE.finditer(text):
            line = text.count("\n", 0, found.start(2)) + 1
            yield Example(name, line, textwrap.dedent(found[2]))


def defined(source: str) -> set[str]:
    """The names that an example gives a meaning for those after it."""

    found: set[str] = set()
    pending: list[ast.AST] = [ast.parse(source)]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            found.add(node.name)
        elif isinstance(node, ast.Import | ast.ImportFrom):
            found |= {(each.asname or each.name).split(".")[0] for each in node.names}
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            found.add(node.id)
        elif not isinstance(
            node, ast.Lambda | ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
        ):
            pending.extend(ast.iter_child_nodes(node))
    return found


def used(source: str) -> set[str]:
    names = {node.id for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Name)}
    return names - defined(source) - set(dir(builtins))


def misfits(found: Iterable[Example], folder: Path, *, whole: bool = False) -> list[str]:
    """What mypy has to say about the examples.

    About a name that is defined nowhere only when each is a whole file, and
    not for a part of what the reader has.
    """

    folder.mkdir()
    modules: dict[str, Example] = {}
    earlier: dict[tuple[str, str], str] = {}
    for example in found:
        module = f"{re.sub(r'[^a-z0-9]', '_', example.document.lower())}__{example.line}"
        document = example.document
        known = sorted(name for name in used(example.source) if (document, name) in earlier)
        head = "; ".join(f"from {earlier[document, name]} import {name}" for name in known)
        # The first line of a document is its title, so there is room for them.
        text = head + "\n" * (example.line - 1) + example.source
        (folder / f"{module}.py").write_text(text, encoding="utf-8")
        modules[module] = example
        earlier |= {(document, name): module for name in defined(example.source)}
    settings = MYPY.replace("name-defined, ", "") if whole else MYPY
    (folder / "mypy.ini").write_text(settings, encoding="utf-8")
    command = [sys.executable, "-m", "mypy", "--config-file", "mypy.ini", "--no-error-summary"]
    done = subprocess.run(
        [*command, "--cache-dir", os.devnull, "--no-pretty", "."],
        cwd=folder,
        env={**os.environ, "MYPYPATH": str(ROOT / "src"), "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert done.returncode in (0, 1), done.stdout + done.stderr
    said = []
    for line in done.stdout.splitlines():
        about = re.fullmatch(r"(\w+)\.py:(\d+): (error|note): (.*)", line)
        assert about is not None and about[1] in modules, line
        # A value that the reader has to put in is written "...".
        a_placeholder = "EllipsisType" in line or '"ellipsis"' in line
        if about[3] == "error" and not a_placeholder:
            said.append(f"{modules[about[1]].document}:{about[2]}: {about[4]}")
    return said


def public_names() -> dict[str, str]:
    """Every public name of the package, and the module that has it."""

    found: dict[str, str] = {}
    for module in pkgutil.walk_packages(package.__path__, f"{package.__name__}."):
        if any(part.startswith("_") for part in module.name.split(".")):
            continue
        try:
            names = getattr(importlib.import_module(module.name), "__all__", ())
        except (ImportError, LookupError):  # An adapter for what is not installed.
            continue
        found |= dict.fromkeys(names, module.name)
    return found | dict.fromkeys(package.__all__, package.__name__)


def test_each_example_is_python() -> None:
    wrong = []
    for example in examples(DOCUMENTS):
        try:
            compile(example.source, "example", "exec", ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
        except SyntaxError as error:
            wrong.append(f"{example.at(error.lineno)}: {error.msg}")

    assert wrong == []


def test_what_an_example_uses_is_imported() -> None:
    """There, or in an example before it. Otherwise a reader has to look for it."""

    others = {name: module for module, names in ELSEWHERE.items() for name in names.split()}
    modules, known, missing = public_names() | others, set(), []
    # What the example project shows of its files is imported there.
    guides = [path for path in DOCUMENTS if "examples" not in path.parts]
    for example in examples(guides):
        for name in sorted(used(example.source)):
            if name in modules and (example.document, name) not in known:
                missing.append(f"{example.at(1)}: import {modules[name]} {name}")
        known |= {(example.document, name) for name in defined(example.source)}

    assert missing == []


def test_the_examples_fit_the_package(tmp_path: Path) -> None:
    pytest.importorskip("mypy")
    found = list(examples(DOCUMENTS))

    assert len(found) > 80
    assert misfits(found, tmp_path / "examples") == []


def test_an_example_that_does_not_fit_is_noticed(tmp_path: Path) -> None:
    pytest.importorskip("mypy")
    document = tmp_path / "guide.md"
    document.write_text(
        """\
# A guide

```python
from session_armor import SessionArmorConfig, SessionGuard

guard = SessionGuard(SessionArmorConfig(state_key=KEY, idle_time=900))
```

Later:

```python
verdict = guard.evalute(request.session, user, client)
verdict = guard.evaluate(request.session, user, client=...)
if verdict.is_ok:
    from session_armor import NoSuchName
```
""",
        encoding="utf-8",
    )

    said = misfits(examples([document], tmp_path), tmp_path / "examples")

    assert [line.split(": ")[0] for line in said] == [
        "guide.md:6",
        "guide.md:12",
        "guide.md:14",
        "guide.md:15",
    ]
    assert '"idle_time" for "SessionArmorConfig"' in said[0] and '"evalute"' in said[1]
