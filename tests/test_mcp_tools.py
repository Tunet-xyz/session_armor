"""The MCP tools that compute: settings review and reference lookup."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import json
import logging
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import session_armor
from session_armor.adapters.django import checks as armor_checks
from session_armor.mcp import server as mcp_server
from session_armor.mcp.server import call_tool, load_contract, read_resource
from tests.test_docs_code import Example, misfits

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "".join(
    path.read_text(encoding="utf-8")
    for path in sorted((ROOT / "src" / "session_armor" / "adapters").rglob("*.py"))
)
CONTRACT = load_contract()
REFERENCE = mcp_server._resource_data(CONTRACT, "reference")
SESSIONS = "django.contrib.sessions.middleware.SessionMiddleware"
AUTH = "django.contrib.auth.middleware.AuthenticationMiddleware"
ARMOR = "session_armor.adapters.django.SessionSecurityMiddleware"
HARDENED = {
    "MIDDLEWARE": [SESSIONS, AUTH, ARMOR],
    "SECRET_KEY": "k" * 32,
    "SESSION_ENGINE": "session_armor.adapters.django.backends.db",
    "SESSION_COOKIE_SECURE": True,
    "SESSION_ARMOR_REQUIRE_ESTABLISH": True,
}


def review(settings: object) -> dict[str, Any]:
    return call_tool(CONTRACT, "review_settings", {"settings": settings})


def finding_ids(result: dict[str, Any]) -> list[str]:
    return [finding["id"] for finding in result["structuredContent"]["findings"]]


def test_a_hardened_configuration_has_no_findings() -> None:
    result = review(HARDENED)

    assert result["isError"] is False
    assert result["structuredContent"] == {
        "findings": [],
        "errorCount": 0,
        "warningCount": 0,
        "notes": [],
        "errors": [],
    }
    assert "Reviewed 5 setting(s): 0 error(s), 0 warning(s)." in result["content"][0]["text"]


def test_the_review_runs_the_real_system_checks() -> None:
    result = review(
        {
            "MIDDLEWARE": [SESSIONS, ARMOR, AUTH],
            "SECRET_KEY": "k" * 20,
            "SESSION_ARMOR_IDLE_TIMEOUT": "30m",
            "SESSION_COOKIE_SECURE": False,
        }
    )

    content = result["structuredContent"]
    assert finding_ids(result) == [
        "session_armor.E001",
        "session_armor.E003",
        "session_armor.W010",
        "session_armor.W013",
        "session_armor.W013",
        "session_armor.W015",
        "session_armor.W027",
    ]
    assert (content["errorCount"], content["warningCount"]) == (2, 5)
    first = content["findings"][0]
    assert first["level"] == "error"
    assert first["message"] == (
        "SESSION_ARMOR_IDLE_TIMEOUT must be a positive integer no greater than one year."
    )
    assert first["hint"]
    assert content["findings"][2]["level"] == "warning"
    assert "2 error(s), 5 warning(s)" in result["content"][0]["text"]


def test_deployment_advice_is_included() -> None:
    result = review({**HARDENED, "SECRET_KEY": "k" * 20, "SESSION_ARMOR_REQUIRE_ESTABLISH": False})

    assert finding_ids(result) == [
        "session_armor.W013",
        "session_armor.W013",
        "session_armor.W015",
    ]


def test_settings_of_the_running_process_do_not_leak_into_a_review() -> None:
    """tests.settings sets a pepper and no cookie flags; a review sees only what it is given."""

    result = review({"SESSION_ARMOR_REQUIRE_ESTABLISH": True, "SESSION_COOKIE_SECURE": True})

    assert finding_ids(result) == ["session_armor.W027"]
    assert result["structuredContent"]["notes"] == [
        "MIDDLEWARE was not given, so middleware order was not reviewed.",
        "SECRET_KEY was not given, so its length was not reviewed. Never send a "
        "real key: a placeholder of the same length is enough.",
    ]
    from django.conf import settings

    assert settings.SESSION_ARMOR_AUDIT_PEPPER == "test-audit-pepper-long-enough"
    assert settings.SECRET_KEY == "test-secret-key-not-for-production"


def test_an_empty_review_reports_the_defaults() -> None:
    assert finding_ids(review({})) == [
        "session_armor.W010",
        "session_armor.W015",
        "session_armor.W027",
    ]


def test_a_dedicated_state_key_is_reviewed_without_a_secret_key() -> None:
    for secret_key in ("", None):
        result = review({**HARDENED, "SECRET_KEY": secret_key, "SESSION_ARMOR_STATE_KEY": "s" * 16})

        assert finding_ids(result) == ["session_armor.W013"]
        (finding,) = result["structuredContent"]["findings"]
        assert finding["message"].startswith("SESSION_ARMOR_STATE_KEY")
        assert len(result["structuredContent"]["notes"]) == 1


def test_keys_are_never_returned() -> None:
    secret = "do-not-echo-" + "z" * 24
    result = review({**HARDENED, "SECRET_KEY": secret, "SESSION_ARMOR_AUDIT_PEPPER": "p" * 5})

    assert finding_ids(result) == ["session_armor.E001"]
    assert secret not in json.dumps(result)
    assert "ppppp" not in json.dumps(result)


def test_only_django_and_session_armor_middleware_is_imported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    imported: list[str] = []
    real_import = armor_checks.import_string

    def recording_import(path: str) -> object:
        imported.append(path)
        return real_import(path)

    monkeypatch.setattr(armor_checks, "import_string", recording_import)
    result = review(
        {
            **HARDENED,
            "MIDDLEWARE": [
                SESSIONS,
                "antigravity.Middleware",
                AUTH,
                7,
                "myapp.security.Gate",
                ARMOR,
            ],
        }
    )

    assert finding_ids(result) == []
    assert all(path.startswith(("django.", "session_armor.")) for path in imported)
    assert imported
    (note,) = result["structuredContent"]["notes"]
    assert note.startswith("3 MIDDLEWARE entries outside django.* and session_armor.* were not")
    assert "antigravity" not in sys.modules


@pytest.mark.parametrize(
    "engine",
    [
        "antigravity",
        "shop.sessions",
        "session_armored.db",
        "djangoo.db",
        ".backends.db",
        "",
        None,
        5,
    ],
)
def test_an_engine_named_in_a_review_is_never_imported(
    monkeypatch: pytest.MonkeyPatch, engine: object
) -> None:
    imported: list[object] = []
    monkeypatch.setattr(armor_checks, "import_module", imported.append)

    result = review({**HARDENED, "SESSION_ENGINE": engine})

    assert finding_ids(result) == []
    assert imported == [""] and "antigravity" not in sys.modules
    (note,) = result["structuredContent"]["notes"]
    assert note.startswith("SESSION_ENGINE is outside django.* and session_armor.*, so it was not")


@pytest.mark.parametrize(
    ("engine", "expected"),
    [
        ("django.contrib.sessions.backends.cached_db", ["session_armor.W027"]),
        ("session_armor.adapters.django.backends.cached_db", []),
        # Imported, and no engine: Django says so at the first request.
        ("django.conf", []),
        ("session_armor.mcp.no_such_module", []),
    ],
)
def test_an_engine_of_these_packages_is_reviewed(engine: str, expected: list[str]) -> None:
    result = review({**HARDENED, "SESSION_ENGINE": engine})

    assert finding_ids(result) == expected
    assert result["structuredContent"]["notes"] == []


def test_positions_of_skipped_middleware_are_kept() -> None:
    result = review({**HARDENED, "MIDDLEWARE": [SESSIONS, ARMOR, "myapp.Middleware", AUTH]})

    assert finding_ids(result) == ["session_armor.E003"]


@pytest.mark.parametrize(
    "settings, unknown",
    [
        ({"SESSION_ARMOR_IDLE_TIMOUT": 900}, "SESSION_ARMOR_IDLE_TIMOUT"),
        ({"DATABASES": {}, "DEBUG": True}, "DATABASES, DEBUG"),
        ({"INSTALLED_APPS": ["os"]}, "INSTALLED_APPS"),
        ({"session_armor_idle_timeout": 1}, "session_armor_idle_timeout"),
    ],
)
def test_settings_the_package_does_not_read_are_refused(settings: Any, unknown: str) -> None:
    result = review(settings)

    assert result["isError"] is True
    text = result["content"][0]["text"]
    assert f"nothing was reviewed: {unknown}." in text
    assert "SESSION_COOKIE_SECURE" in text


def test_every_setting_the_package_reads_can_be_reviewed() -> None:
    settings = dict.fromkeys(re.findall(r'"(SESSION_ARMOR_[A-Z0-9_]+)"', SOURCE), None)

    result = review({**settings, **dict.fromkeys(mcp_server.DJANGO_REVIEW_SETTINGS, None)})

    assert result["isError"] is False or "could not be reviewed" in result["content"][0]["text"]
    assert "not settings SessionArmor reads" not in result["content"][0]["text"]


def test_a_nist_level_adds_its_findings_to_the_review() -> None:
    assert finding_ids(review(HARDENED)) == []

    found = finding_ids(review({**HARDENED, "SESSION_ARMOR_NIST_AAL": 3}))
    # Thirty idle minutes against fifteen, no cookie prefix, and Django's two-week cookie.
    assert found == ["session_armor.W021", "session_armor.W022", "session_armor.W023"]

    aligned = {
        **HARDENED,
        "SESSION_ARMOR_NIST_AAL": 3,
        "SESSION_ARMOR_IDLE_TIMEOUT": 900,
        "SESSION_COOKIE_NAME": "__Host-sessionid",
        "SESSION_COOKIE_AGE": 28_800,
    }
    assert finding_ids(review(aligned)) == []
    assert finding_ids(review({**aligned, "SESSION_ARMOR_NIST_AAL": 4})) == ["session_armor.E007"]


@pytest.mark.parametrize("middleware", ["not-a-list", {"a": 1}, 5])
def test_an_unusable_middleware_value_is_reported(middleware: object) -> None:
    result = review({"MIDDLEWARE": middleware})

    assert result["isError"] is True
    assert result["content"][0]["text"] == "The settings could not be reviewed: TypeError."


@pytest.mark.parametrize("settings", ["text", ["SESSION_ARMOR_BIND_IP"], None, 5])
def test_settings_must_be_an_object(settings: object) -> None:
    with pytest.raises(TypeError, match="argument settings must be of type object"):
        review(settings)
    with pytest.raises(TypeError, match="argument settings must be of type object"):
        mcp_server._review_result(CONTRACT, {"settings": settings})


def test_the_review_says_when_django_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "django", None)

    result = review(HARDENED)

    assert result["isError"] is True
    assert 'pip install "SessionArmor[django]"' in result["content"][0]["text"]


def test_the_review_works_in_a_fresh_server_process_without_a_django_project() -> None:
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "review_settings",
            "arguments": {"settings": {"MIDDLEWARE": [SESSIONS, ARMOR, AUTH]}},
        },
    }
    environment = {
        name: value for name, value in os.environ.items() if name != "DJANGO_SETTINGS_MODULE"
    }
    # A project settings module that does not exist: the server must never load it.
    environment["DJANGO_SETTINGS_MODULE"] = "project_that_does_not_exist.settings"
    environment["PYTHONPATH"] = str(ROOT / "src")

    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "session_armor.mcp"],
        input=json.dumps(request) + "\n" + json.dumps({**request, "id": 2}) + "\n",
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        check=True,
    )

    replies = [json.loads(line) for line in completed.stdout.splitlines()]
    assert [reply["id"] for reply in replies] == [1, 2]
    for reply in replies:
        ids = [finding["id"] for finding in reply["result"]["structuredContent"]["findings"]]
        assert ids == [
            "session_armor.E003",
            "session_armor.W010",
            "session_armor.W015",
            "session_armor.W027",
        ]


def reference(topic: object, name: object = None) -> dict[str, Any]:
    arguments = {"topic": topic} if name is None else {"topic": topic, "name": name}
    return call_tool(CONTRACT, "get_reference", arguments)


def test_reference_lists_a_topic_and_returns_one_entry() -> None:
    listing = reference("recipes")
    entry = reference("termination-reasons", "claim_drift")

    assert listing["isError"] is False
    assert listing["structuredContent"]["names"] == list(REFERENCE["recipes"])
    assert "install_middleware" in listing["content"][0]["text"]
    assert entry["structuredContent"] == {
        "topic": "termination-reasons",
        "name": "claim_drift",
        "entry": REFERENCE["termination-reasons"]["claim_drift"],
    }
    assert "rebaseline_claims" in entry["content"][0]["text"]


def test_a_recipe_is_returned_as_its_summary_and_code_and_text_as_text() -> None:
    recipe = REFERENCE["recipes"]["revoke_sessions"]

    assert reference("recipes", "revoke_sessions")["content"][0]["text"] == (
        f"{recipe['summary']}\n\n{recipe['code']}"
    )
    assert (
        reference("quantum-readiness", "what_to_do")["content"][0]["text"]
        == (REFERENCE["quantum-readiness"]["what_to_do"])
    )


def test_an_unknown_entry_names_the_known_ones_and_an_unknown_topic_is_invalid() -> None:
    result = reference("settings", "S" * 500)

    assert result["isError"] is True
    assert "Known names: SESSION_ARMOR_ABSOLUTE_TIMEOUT" in result["content"][0]["text"]
    assert "S" * 201 not in result["content"][0]["text"]
    with pytest.raises(ValueError, match="argument topic must be one of"):
        reference("secrets")
    with pytest.raises(ValueError, match="topic must be one of"):
        mcp_server._reference_result(CONTRACT, {"topic": 5})


def test_the_reference_topics_match_the_tool_schema_and_the_resource() -> None:
    tool = next(tool for tool in CONTRACT["tools"] if tool["name"] == "get_reference")
    resource = json.loads(
        read_resource(CONTRACT, "opensource://session_armor/reference")["contents"][0]["text"]
    )

    assert tool["inputSchema"]["properties"]["topic"]["enum"] == sorted(REFERENCE)
    assert resource == REFERENCE
    assert mcp_server._resource_data({"offering": {"id": "x"}, "resources": []}, "reference") == {}


def test_the_settings_reference_covers_exactly_the_settings_the_package_reads() -> None:
    assert set(REFERENCE["settings"]) == set(re.findall(r'"(SESSION_ARMOR_[A-Z0-9_]+)"', SOURCE))
    for name, entry in REFERENCE["settings"].items():
        assert set(entry) == {"default", "type", "effect", "guidance"}, name


def test_documented_defaults_match_the_code() -> None:
    for name, default in re.findall(
        r'_(?:seconds|boolean)\(\s*"(SESSION_ARMOR_[A-Z0-9_]+)", ([0-9_]+|True|False)', SOURCE
    ):
        expected = {"True": True, "False": False}.get(default, None)
        if expected is None:
            expected = int(default)
        assert REFERENCE["settings"][name]["default"] == expected, name
    assert REFERENCE["settings"]["SESSION_ARMOR_TRUSTED_PROXY_DEPTH"]["default"] == 0


def test_the_system_check_reference_covers_exactly_the_registered_checks() -> None:
    ids = set(re.findall(r'id="(session_armor\.[EW]\d{3})"', SOURCE))
    public = mcp_server._resource_data(CONTRACT, "public-apis")

    assert set(REFERENCE["system-checks"]) == ids
    assert public["systemChecks"] == sorted(ids)
    for check_id, entry in REFERENCE["system-checks"].items():
        assert set(entry) == {"level", "meaning", "fix"}, check_id
        assert entry["level"].startswith("error" if ".E" in check_id else "warning"), check_id


def test_the_termination_reason_reference_covers_exactly_the_reasons_in_the_source() -> None:
    # The adapters, and the module they share with the engine for impersonation.
    shared = (ROOT / "src" / "session_armor" / "impersonation.py").read_text(encoding="utf-8")
    reasons = set(
        re.findall(r'(?:return|violation =) "([a-z_]+)"', SOURCE + shared)
        + re.findall(r'GateDecision\.reject\("([a-z_]+)"\)', SOURCE)
    )
    reasons.discard("gate_evaluation_error")
    public = mcp_server._resource_data(CONTRACT, "public-apis")

    assert set(REFERENCE["termination-reasons"]) == reasons
    assert set(public["terminationReasons"]) == reasons - {"trusted_session_required"}


def test_recipes_that_name_a_check_or_recipe_name_a_real_one() -> None:
    text = json.dumps(REFERENCE)

    for check_id in re.findall(r"session_armor\.[EW]\d{3}", text):
        assert check_id in REFERENCE["system-checks"], check_id
    for name in re.findall(r"[Rr]ecipe ([a-z_]+)", text):
        assert name in REFERENCE["recipes"], name


@pytest.fixture
def audit_logger_is_put_back() -> Iterator[None]:
    """A recipe may configure the audit logger, which later tests listen to."""

    audit = logging.getLogger("security.audit")
    before = (list(audit.handlers), audit.level, audit.propagate)
    yield
    audit.handlers[:], level, audit.propagate = before
    audit.setLevel(level)


@pytest.mark.parametrize("name", list(REFERENCE["recipes"]))
@pytest.mark.usefixtures("audit_logger_is_put_back")
def test_every_recipe_runs_against_this_package(name: str) -> None:
    recipe = REFERENCE["recipes"][name]
    assert set(recipe) == {"summary", "requires", "code"}
    if "access_gate" in recipe["code"]:
        access_gate = pytest.importorskip("access_gate")
        if not hasattr(access_gate, "SESSION_ASSURANCE_SCHEMA"):
            pytest.skip("this recipe needs AccessGate 1.2 with step-up session requirements")

    for framework in ("fastapi", "flask", "channels"):
        if re.search(rf"^from {framework}[. ]", recipe["code"], re.MULTILINE):
            pytest.importorskip(framework)
    if "\nimport jwt" in recipe["code"]:
        pytest.importorskip("jwt")

    # Definitions and settings only: running a recipe handles no request.
    exec(compile(recipe["code"], f"recipe:{name}", "exec"), {"__name__": "__main__"})  # noqa: S102


def test_the_recipes_fit_the_types_of_the_package(tmp_path: Path) -> None:
    pytest.importorskip("mypy")
    recipes = [Example(name, 1, each["code"]) for name, each in REFERENCE["recipes"].items()]

    assert misfits(recipes, tmp_path / "recipes", whole=True) == []


def test_the_public_api_list_names_real_exports() -> None:
    for name in CONTRACT["publicAccess"]["pythonApi"]:
        assert name in session_armor.__all__, name
    public = mcp_server._resource_data(CONTRACT, "public-apis")
    for name in public["functions"]:
        assert name in session_armor.__all__, name
    for path in public["testHelpers"]:
        module, _, name = path.rpartition(".")
        assert name in importlib.import_module(module).__all__, path
    for framework, description in public["frameworkAdapters"].items():
        if framework == "other":
            continue
        module = description.split(" ", 1)[0]
        assert importlib.util.find_spec(module) is not None, module


def test_the_extension_points_are_the_hooks_that_the_middleware_has() -> None:
    from session_armor.adapters.django import (
        AuditMiddleware,
        GateMiddleware,
        SessionSecurityMiddleware,
    )

    classes = (SessionSecurityMiddleware, AuditMiddleware, GateMiddleware)
    listed = mcp_server._resource_data(CONTRACT, "public-apis")["extensionPoints"]
    named: set[str] = set()
    for entry in listed:
        parsed = re.match(r"(?:(\w+)\.)?(\w+)(?:\(([^)]*)\))?", entry)
        assert parsed is not None, entry
        owner, name, arguments = parsed.groups()
        owners = [each for each in classes if owner in (None, each.__name__)]
        having = [each for each in owners if hasattr(each, name)]
        assert having, entry
        if arguments is not None:
            real = [
                each
                for each in inspect.signature(getattr(having[0], name)).parameters
                if each != "self"
            ]
            assert re.findall(r"(?:^|, )(\w+)", arguments) == real, entry
        named.add(name)

    hook = re.compile(r"(?:get|on|is|before|after|reload|format)_\w+|check")
    for each in classes:
        for name, value in vars(each).items():
            if hook.fullmatch(name) and callable(getattr(each, name)) and value is not None:
                assert name in named, f"{each.__name__}.{name} is not in extensionPoints"


def test_the_readme_names_every_recipe() -> None:
    readme = (Path(__file__).resolve().parents[1] / "mcp" / "README.md").read_text("utf-8")

    table = readme.split("| Recipe | Shows |")[1].split("\n\n")[0]

    assert sorted(re.findall(r"^\| `(\w+)` \|", table, re.MULTILINE)) == sorted(
        REFERENCE["recipes"]
    )


def test_recipes_import_only_public_names() -> None:
    adapter = session_armor.adapters.django.__all__
    for name, recipe in REFERENCE["recipes"].items():
        for imported in re.findall(
            r"from session_armor\.adapters\.django import (\w+)", recipe["code"]
        ):
            assert imported in adapter, (name, imported)
        for block in re.findall(r"from session_armor import ([\w, ]+)", recipe["code"]):
            for imported in re.findall(r"\w+", block):
                assert imported in session_armor.__all__, (name, imported)


def test_the_recipe_settings_pass_the_review() -> None:
    namespace: dict[str, Any] = {}
    for name in (
        "install_middleware",
        "bind_sessions_at_login",
        "behind_a_proxy",
        "warn_before_a_timeout",
    ):
        exec(compile(REFERENCE["recipes"][name]["code"], name, "exec"), namespace)  # noqa: S102
    settings = {
        name: list(value) if isinstance(value, tuple) else value
        for name, value in namespace.items()
        if name.startswith(("SESSION_", "MIDDLEWARE"))
    }

    result = review({**settings, "SECRET_KEY": "k" * 32})

    assert finding_ids(result) == []
    assert result["structuredContent"]["notes"] == []


def test_computing_tools_are_marked_local_read_and_read_only() -> None:
    computing = {
        tool["name"] for tool in CONTRACT["tools"] if tool["executionMode"] == "local-read"
    }

    assert computing == {"review_settings", "get_reference"}
    for tool in CONTRACT["tools"]:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False


def test_review_reports_an_unusable_audit_signing_key_without_echoing_it() -> None:
    short = "audit-signing-key-too-short"

    weak = review({**HARDENED, "SESSION_ARMOR_AUDIT_SIGNING_KEY": short})
    strong = review({**HARDENED, "SESSION_ARMOR_AUDIT_SIGNING_KEY": "a" * 32})

    assert finding_ids(weak) == ["session_armor.E001"]
    assert "SESSION_ARMOR_AUDIT_SIGNING_KEY" in weak["structuredContent"]["findings"][0]["message"]
    assert short not in json.dumps(weak)
    assert finding_ids(strong) == []


def test_step_up_reference_matches_the_package() -> None:
    from session_armor import step_up
    from session_armor.adapters import django as adapter

    public = mcp_server._resource_data(CONTRACT, "public-apis")

    assert set(public["stepUpReasons"]) == step_up.STEP_UP_REASONS
    for path in public["viewDecorators"]:
        module, _, name = path.rpartition(".")
        assert module == "session_armor.adapters.django" and name in adapter.__all__
    for reason in step_up.STEP_UP_REASONS:
        assert reason in REFERENCE["recipes"]["sudo_mode_view"]["code"]
    assert "session_armor.verify_audit" in public["commands"][0]


def test_a_registry_named_in_a_review_is_never_imported() -> None:
    import sys

    module = "tests.registry_that_must_not_be_imported"
    result = review(
        {
            **HARDENED,
            "SESSION_ARMOR_REGISTRY": f"{module}.Registry",
            "SESSION_ARMOR_MAX_SESSIONS": 3,
        }
    )

    assert module not in sys.modules
    assert result["isError"] is False and finding_ids(result) == []
    assert any(
        "SESSION_ARMOR_REGISTRY names a class, which was not imported" in note
        for note in result["structuredContent"]["notes"]
    )


def test_a_review_reports_the_in_memory_registry() -> None:
    for path in (
        "session_armor.registry.InMemorySessionRegistry",
        "session_armor.InMemorySessionRegistry",
    ):
        result = review({**HARDENED, "SESSION_ARMOR_REGISTRY": path})

        assert result["isError"] is False and finding_ids(result) == ["session_armor.W018"]
        assert not any("was not imported" in note for note in result["structuredContent"]["notes"])


def test_a_review_says_a_registry_needs_sessions_bound_at_login() -> None:
    result = review(
        {
            **HARDENED,
            "SESSION_ARMOR_REGISTRY": "app.Registry",
            "SESSION_ARMOR_REQUIRE_ESTABLISH": False,
        }
    )

    assert "session_armor.E001" in finding_ids(result)
    assert "SESSION_ARMOR_REQUIRE_ESTABLISH = True" in str(result["structuredContent"])


def test_a_review_still_checks_the_other_registry_settings() -> None:
    limit_without_registry = review({**HARDENED, "SESSION_ARMOR_MAX_SESSIONS": 3})
    bad_limit = review(
        {**HARDENED, "SESSION_ARMOR_REGISTRY": "app.Registry", "SESSION_ARMOR_MAX_SESSIONS": 0}
    )
    bad_prefix = review({**HARDENED, "SESSION_ARMOR_BIND_IPV6_PREFIX": 8})
    wrong_type = review({**HARDENED, "SESSION_ARMOR_REGISTRY": 5})
    bad_enforcement = review({**HARDENED, "SESSION_ARMOR_BINDING_ENFORCEMENT": "audit"})
    bad_agent = review({**HARDENED, "SESSION_ARMOR_USER_AGENT_BINDING": "family"})

    for result in (
        limit_without_registry,
        bad_limit,
        bad_prefix,
        wrong_type,
        bad_enforcement,
        bad_agent,
    ):
        assert finding_ids(result) == ["session_armor.E001"]
    observing = review({**HARDENED, "SESSION_ARMOR_BINDING_ENFORCEMENT": "observe"})
    assert finding_ids(observing) == ["session_armor.W019"]
