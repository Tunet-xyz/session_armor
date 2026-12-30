"""The examples in the documentation run, with what a reader brings to them.

``test_docs_code.py`` compares them with the package's types. Those do not show
that an example does what the text beside it says. Each test here takes the
examples of a document by name, so one that is added to the document has to be
added here as well. A guide with a test file of its own is run there.
"""

from __future__ import annotations

import ast
import functools
import inspect
import io
import json
import logging
import logging.config
import re
import sys
import textwrap
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from django.apps import AppConfig
from django.contrib.auth.models import Group, User
from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.core.cache import cache
from django.core.checks import run_checks
from django.http import HttpResponse
from django.test import Client, RequestFactory
from django.urls import path
from django.utils.module_loading import import_string

from session_armor import (
    ASSURANCE_CONTEXT_KEY,
    ClientContext,
    SessionAssurance,
    SessionIdentity,
)
from session_armor.adapters.django import SessionSecurityMiddleware, sessions
from session_armor.adapters.django.registry.models import SessionEntry
from session_armor.adapters.django.registry.store import DatabaseSessionRegistry
from session_armor.registry import InMemorySessionRegistry, SessionRegistry
from session_armor.testing import trusted_assurance
from tests import lifecycle_urls
from tests.test_docs_code import DOCUMENTS, ROOT, Example, examples
from tests.test_mcp_tools import REFERENCE

README = "README.md"
GUIDES = sorted((ROOT / "docs").glob("*.md"))
GUARD = "session_armor.adapters.django.SessionSecurityMiddleware"
KEY = "k" * 32
LONGER = {"SESSION_ARMOR_IDLE_TIMEOUT": 7200}  # For a test that lets time go by.
# The body of a view that the reader has to write.
BODY = {"    ...\n": "    return done(request)\n"}

Run = Callable[..., Any]
Serve = Callable[..., None]


def read(document: str) -> list[Example]:
    return list(examples([ROOT / document]))


def part(example: Example, start: str, end: str | None = None) -> Example:
    """What an example shows from this text on, and before that one."""

    before, found, rest = example.source.partition(start)
    assert found
    line = example.line + before.count("\n")
    return Example(example.document, line, found + (rest.partition(end)[0] if end else rest))


def value(expression: str, **names: object) -> Any:
    return eval(expression, names)  # noqa: S307


def done(request: object = None) -> HttpResponse:
    return HttpResponse("done")


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch) -> Run:
    """Run examples one after the other as one module, which a setting can name."""

    def run(
        *found: Example,
        name: str = "an_example",
        replace: dict[str, str] | None = None,
        **brought: object,
    ) -> Any:
        module = ModuleType(name)
        module.__package__ = name.rpartition(".")[0]
        module.__dict__.update(done=done, **brought)
        monkeypatch.setitem(sys.modules, name, module)
        left = dict(replace or {})
        for example in found:
            source = example.source
            for old in [old for old in left if old in source]:
                source = source.replace(old, left.pop(old))
            # The lines before it are empty, so an error names the document's line.
            source = "\n" * (example.line - 1) + source
            code = compile(source, example.document, "exec", dont_inherit=True)
            exec(code, module.__dict__)  # noqa: S102
        assert left == {}
        return module

    return run


@pytest.fixture
def start(monkeypatch: pytest.MonkeyPatch) -> Callable[[ModuleType], None]:
    """What Django does with the ``AccountsConfig`` of an example when it starts."""

    package = ModuleType("accounts")
    package.__path__ = [str(ROOT)]
    monkeypatch.setitem(sys.modules, "accounts", package)
    return lambda module: AppConfig.create(f"{module.__name__}.AccountsConfig").ready()


def settings_of(module: ModuleType) -> dict[str, Any]:
    return {name: each for name, each in vars(module).items() if name.isupper()}


def test_each_document_with_examples_has_a_test_that_runs_them() -> None:
    tests = "".join(
        path.read_text(encoding="utf-8")
        for path in Path(__file__).parent.glob("test_*.py")
        if path.name not in ("test_docs_code.py", "test_docs_text.py")
    )
    documents = {example.document for example in examples(DOCUMENTS)}

    assert {name for name in documents if name.removeprefix("docs/") not in tests} == set()


# -- a Django site ------------------------------------------------------------

TEMPLATES = {
    "sessions.html": """{% for each in sessions %}{{ each.session_identifier }} \
{{ each.client_label }}{% if each.session_identifier == current %} this one{% endif %}
{% endfor %}""",
    "verify.html": "{% if error %}That is not the code.{% else %}The code, please.{% endif %}",
}


@pytest.fixture
def audit_logger() -> Iterator[logging.Logger]:
    """The logger of the audit events, as it was again after an example set it up.

    Django does that too when a test changes ``LOGGING``.
    """

    logger = logging.getLogger("security.audit")
    handlers, level, propagate = logger.handlers[:], logger.level, logger.propagate
    yield logger
    for handler in logger.handlers:
        handler.close()
    logger.handlers[:], logger.propagate = handlers, propagate
    logger.setLevel(level)


@pytest.fixture
def serve(
    settings: Any, db: None, audit_logger: logging.Logger, monkeypatch: pytest.MonkeyPatch
) -> Serve:
    """A site with these paths, besides those of tests/lifecycle_urls.py."""

    for signal in (user_logged_in, user_logged_out):
        # What an example connects is gone again after the test.
        monkeypatch.setattr(signal, "receivers", list(signal.receivers))
    loader = ("django.template.loaders.locmem.Loader", TEMPLATES)
    engine = "django.template.backends.django.DjangoTemplates"
    settings.TEMPLATES = [{"BACKEND": engine, "OPTIONS": {"loaders": [loader]}}]

    def serve(*patterns: Any, armor: tuple[str, ...] = (GUARD,), **changes: object) -> None:
        settings.ROOT_URLCONF = (*patterns, *lifecycle_urls.urlpatterns)
        settings.MIDDLEWARE = [
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
            *armor,
        ]
        for name, each in changes.items():
            setattr(settings, name, each)

    return serve


@pytest.fixture
def ada(db: None) -> User:
    return User.objects.create_user("ada", "ada@example.com", "a long password")


@pytest.fixture
def of_a_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    """Django's user with what the examples read from a user of an identity provider."""

    monkeypatch.setattr(User, "sub", property(lambda user: f"auth0|{user.pk}"), raising=False)
    for name, each in {"platform": "shop", "organization_uuid": 7}.items():
        monkeypatch.setattr(User, name, each, raising=False)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Time goes by when a test says so."""

    clock = SimpleNamespace(now=float(int(time.time())))
    monkeypatch.setattr(time, "time", lambda: clock.now)
    return clock


def browser(user: str = "ada", agent: str = "Browser/1.0") -> Client:
    client = Client(HTTP_USER_AGENT=agent, REMOTE_ADDR="203.0.113.5")
    assert client.get(f"/sign-in/{user}/").status_code == 200
    return client


def get(client: Client, url: str) -> tuple[int, str]:
    """The status of the answer, and where it sends the browser."""

    answer = client.get(url)
    return answer.status_code, answer.get("Location", "")


def events(caplog: pytest.LogCaptureFixture, name: str) -> list[dict[str, Any]]:
    said = [
        json.loads(record.getMessage().partition(" ")[2])
        for record in caplog.records
        if record.name == "security.audit"
    ]
    return [event for event in said if event["event"] == name]


# -- the readme ---------------------------------------------------------------


def test_the_readme_on_gates(run: Run, serve: Serve, ada: User, of_a_provider: None) -> None:
    gate, once = read(README)[2:4]
    accepted: set[int] = set()
    asked: list[object] = []

    def has_accepted(request: Any) -> bool:
        asked.append(request)
        return request.user.pk in accepted

    def accept(request: Any) -> HttpResponse:
        if request.method == "POST":
            accepted.add(request.user.pk)
            page.ComplianceGate.invalidate(request)
        return done(request)

    armor = (GUARD, "an_example.ComplianceGate")
    serve(path("", done), path("accept-terms/", accept), armor=armor)
    page = run(gate, user_accepted_current_terms=has_accepted)
    client = browser()
    assert get(client, "/") == get(client, "/") == (302, "/accept-terms/")
    assert get(client, "/accept-terms/") == (200, "")
    assert client.post("/accept-terms/").status_code == 200
    assert get(client, "/") == get(client, "/") == (200, "")
    assert len(asked) == 2  # An answer is kept until it is taken back.

    page = run(gate, once, user_accepted_current_terms=has_accepted)
    client = browser()
    asked.clear()
    assert get(client, "/") == get(client, "/") == (200, "")
    accepted.clear()
    try:
        cache.set("compliance_version:shop", "2027-01")
        assert get(client, "/") == get(client, "/") == (403, "")
    finally:
        cache.delete("compliance_version:shop")
    assert len(asked) == 2  # The session is asked once more, about the new version.


def test_the_readme_on_a_middleware_of_ones_own(
    run: Run,
    serve: Serve,
    ada: User,
    of_a_provider: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    custom, receiver = read(README)[4:6]
    calls = "# After a reviewed server-side claim update"
    middleware = part(custom, "from session_armor", calls)
    seen: list[SessionAssurance] = []

    def change_claims(request: Any) -> HttpResponse:
        monkeypatch.setattr(User, "organization_uuid", 8)
        names = {"request": request, "user": request.user, "updated_user": request.user}
        run(part(custom, calls), name="calls", MySessionSecurity=page.MySessionSecurity, **names)
        seen.append(request.session_assurance)
        return done()

    armor = ("an_example.MySessionSecurity",)
    serve(path("health/", done), path("change/", change_claims), armor=armor)
    page = run(middleware, receiver)
    caplog.set_level(logging.INFO)

    client = browser()
    [began] = events(caplog, "session.established")
    assert "first_use" not in began  # The login has bound it, and not a request.
    assert get(client, "/change/") == (200, "")
    assert seen[0].trusted and seen[0].subject_identifier == f"auth0|{ada.pk}"
    assert client.get("/me/").json()["reason"] == "validated"
    monkeypatch.setattr(User, "organization_uuid", 9)
    assert get(client, "/health/") == (200, "")
    assert get(client, "/me/") == (302, "/shop/login/")


def test_the_readme_on_revoked_sessions(
    run: Run, serve: Serve, ada: User, clock: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    serve(armor=("an_example.MySessionSecurity",))
    run(read(README)[6], SessionSecurityMiddleware=SessionSecurityMiddleware)
    monkeypatch.setattr(User, "sessions_revoked_at", None, raising=False)

    client = browser()
    assert client.get("/me/").json()["reason"] == "validated"
    clock.now += 60
    revoked_at = datetime.fromtimestamp(clock.now - 1, tz=timezone.utc)
    monkeypatch.setattr(User, "sessions_revoked_at", revoked_at)
    assert get(client, "/me/")[0] == 302


def test_the_readme_on_binding(
    run: Run, serve: Serve, ada: User, caplog: pytest.LogCaptureFixture
) -> None:
    serve(**settings_of(run(read(README)[7])))
    caplog.set_level(logging.INFO)
    client = browser(agent="Chrome/143.0")

    for agent, told in (("Chrome/144.0", []), ("Firefox/146.0", [["user_agent"]])):
        client.defaults["HTTP_USER_AGENT"] = agent
        assert client.get("/me/").json()["reason"] == "validated"
        changes = events(caplog, "session.binding_changed")
        assert [event["factors"] for event in changes] == told


def test_the_readme_on_sensitive_views(
    run: Run, serve: Serve, ada: User, clock: SimpleNamespace
) -> None:
    recent, methods = read(README)[8:10]
    billing = run(recent, name="billing", replace=BODY)
    payouts = run(methods, name="payouts", replace=BODY)
    serve(
        path("export/", billing.export_billing),
        path("payout/", payouts.approve_payout),
        path("verify/", lambda request: payouts.verify_code(request) or done()),
        **LONGER,
    )
    user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)

    client = browser()
    assert get(client, "/export/") == (200, "")
    assert get(client, "/payout/") == (302, "/verify/?next=/payout/")
    assert get(client, "/verify/") == get(client, "/payout/") == (200, "")
    clock.now += 301
    assert get(client, "/payout/") == (302, "/verify/?next=/payout/")
    clock.now += 300
    assert get(client, "/export/") == (302, "/login/?next=/export/")
    assert client.post("/export/").status_code == 403
    assert client.get("/me/").json()["reason"] == "validated"


def test_the_readme_on_logs(
    run: Run,
    serve: Serve,
    ada: User,
    of_a_provider: None,
    audit_logger: logging.Logger,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    custom, siem, signing, verify = read(README)[11:]
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "a key of at least thirty-two bytes")
    monkeypatch.chdir(tmp_path)
    signed = settings_of(run(signing))
    armor = (GUARD, "an_example.MyAudit")
    serve(path("health/", done), armor=armor, **signed)
    run(custom)

    logging.config.dictConfig(run(siem, name="siem").LOGGING)
    documents = audit_logger.handlers[0].stream = io.StringIO()  # type: ignore[attr-defined]
    audit_logger.addHandler(logging.FileHandler("audit.log", encoding="utf-8"))
    client = browser()
    # Those that succeed are written for debugging only.
    for url, status in (("/me/", 200), ("/health/no", 404), ("/no", 404), ("/no", 404)):
        assert client.get(url).status_code == status
    audit_logger.handlers[-1].flush()

    lines = Path("audit.log").read_text("utf-8").splitlines()
    began, *requests = [json.loads(line.partition(" ")[2]) for line in lines]
    assert began["event"] == "session.established"
    assert [(event["event"], event["path"]) for event in requests] == [
        ("request.completed", "/no"),
        ("request.completed", "/no"),
    ]
    named = {"uid": f"auth0|{ada.pk}", "platform": "shop", "org": "7"}
    assert requests[-1].items() >= named.items()
    written = [json.loads(line) for line in documents.getvalue().splitlines()]
    assert [each["metadata"]["product"]["name"] for each in written] == ["SessionArmor"] * 3

    key = signed["SESSION_ARMOR_AUDIT_SIGNING_KEY"]
    report = run(verify, key=key).report
    assert report.ok and report.verified == len(lines)
    first, second, third = lines
    changed = second.replace("/no", "/yes")
    altered = [first, third, third, changed, 'AUDIT {"event":"request.completed"}']
    Path("audit.log").write_text("\n".join(altered), "utf-8")
    report = run(verify, key=key).report
    found = [bool(each) for each in (report.invalid, report.unsigned, report.gaps, report.replayed)]
    assert found == [True, True, True, True] and not report.ok


# -- session records ----------------------------------------------------------


def test_the_guide_to_sessions_in_django(
    run: Run, serve: Serve, ada: User, start: Callable[[ModuleType], None]
) -> None:
    first, config, pages, password = read("docs/sessions.md")[:4]
    chosen = settings_of(run(first, name="settings"))
    for name in chosen.pop("INSTALLED_APPS"):
        AppConfig.create(name)
    views = run(pages, password, name="views", replace=BODY)
    serve(
        path("sessions/", views.my_sessions, name="my-sessions"),
        path("sessions/end/<str:identifier>/", views.end_one),
        path("sessions/end-others/", views.end_others),
        path("password/", views.change_password),
        **chosen,
    )
    start(run(config))

    def listed(client: Client) -> list[str]:
        return client.get("/sessions/").content.decode().splitlines()

    phone, laptop = browser(agent="Phone/1.0"), browser(agent="Laptop/1.0")
    said = listed(laptop)
    assert [line.partition(" ")[2] for line in said] == ["Laptop/1.0 this one", "Phone/1.0"]
    url = f"/sessions/end/{said[1].split()[0]}/"
    assert laptop.get(url).status_code == 405
    answer = laptop.post(url)
    assert (answer.status_code, answer["Location"]) == (302, "/sessions/")
    assert len(listed(laptop)) == 1 and get(phone, "/me/")[0] == 302

    phone = browser(agent="Phone/1.0")
    assert laptop.post("/sessions/end-others/").status_code == 302
    assert len(listed(laptop)) == 1 and get(phone, "/me/")[0] == 302

    phone = browser(agent="Phone/1.0")
    form = {"old_password": "a long password", "new_password1": "wrong", "new_password2": "typed"}
    assert laptop.post("/password/", form).status_code == 200
    assert len(listed(laptop)) == 2  # Nothing was changed, so nothing is ended.
    form |= dict.fromkeys(("new_password1", "new_password2"), "another long password")
    assert laptop.post("/password/", form).status_code == 200
    # Django itself does not accept the phone's session any more.
    assert len(listed(laptop)) == 1 and phone.get("/me/").json()["user"] is None

    assert SessionEntry.objects.count() == 1
    laptop.get("/sign-out/")
    assert SessionEntry.objects.count() == 0


def test_the_guide_to_sessions_on_labels_and_limits(run: Run, serve: Serve, ada: User) -> None:
    label, limit = read("docs/sessions.md")[4:6]
    store = "session_armor.registry.InMemorySessionRegistry"
    chosen = {"SESSION_ARMOR_REGISTRY": store, "SESSION_ARMOR_REQUIRE_ESTABLISH": True}
    chosen |= settings_of(run(limit, name="settings"))
    serve(armor=("an_example.MySessionSecurity",), **chosen)
    page = run(
        label,
        SessionSecurityMiddleware=SessionSecurityMiddleware,
        describe_device=lambda agent: f"a {agent.partition('/')[0].lower()}",
    )
    user_logged_in.connect(page.MySessionSecurity.establish_on_login)

    clients = [browser(agent=f"{name}/1.0") for name in ("Phone", "Laptop", "Tablet", "Watch")]
    assert [get(client, "/me/")[0] for client in clients] == [302, 200, 200, 200]
    request = SimpleNamespace(user=ada)
    records = sessions.session_records(request, middleware=page.MySessionSecurity)
    assert {record.client_label for record in records} == {"a laptop", "a tablet", "a watch"}


def test_the_guide_to_sessions_on_a_store_of_ones_own(run: Run) -> None:
    store, *methods = read("docs/sessions.md")[6:10]
    page = run(store, *methods, Callable=Callable)
    skeleton = page.RedisSessionRegistry

    def takes(function: Any) -> list[tuple[str, object]]:
        return [(each.name, each.kind) for each in inspect.signature(function).parameters.values()]

    asked_for = [name for name in vars(SessionRegistry) if not name.startswith("_")]
    assert sorted(name for name in vars(skeleton) if not name.startswith("_")) == sorted(asked_for)
    for name in asked_for:
        assert takes(getattr(skeleton, name)) == takes(getattr(SessionRegistry, name)), name
    for name in ("after_commit", "prune", "provider_records"):
        assert takes(getattr(page, name)) == takes(getattr(DatabaseSessionRegistry, name)), name


# -- FastAPI, Flask and the engine ---------------------------------------------

ADA, STAFF = SessionIdentity("7", ("ada@example.com",)), SessionIdentity("staff-1", ("s@example",))
MEMBER = SimpleNamespace(id=7, email="ada@example.com")


def web(app: Any, agent: str = "Browser/1.0") -> Any:
    """A browser for a FastAPI application."""

    from tests.starlette_client import connected

    options = {"base_url": "https://testserver", "headers": {"user-agent": agent}}
    return connected(app, client=("203.0.113.5", 50_000), **options)


def in_fastapi(run: Run, guard: Any, *more: Example, **brought: object) -> Any:
    """The application of the guide to frameworks, and examples that add to it."""

    for name in ("fastapi", "httpx", "itsdangerous"):
        pytest.importorskip(name)
    _, application, *_ = read("docs/frameworks.md")
    return run(application, *more, guard=guard, COOKIE_KEY=KEY, user=MEMBER, **brought)


def in_flask(run: Run, guard: Any, **brought: object) -> Any:
    pytest.importorskip("flask")
    application = read("docs/frameworks.md")[2]
    body = {
        "    subject = g.session_assurance.subject_identifier\n    ...\n": """\
    return {"subject": g.session_assurance.subject_identifier}
"""
    }
    return run(application, guard=guard, user=MEMBER, replace=body, **brought)


def the_guard(run: Run, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("SESSION_ARMOR_STATE_KEY", KEY)
    return run(read("docs/frameworks.md")[0], name="guard").guard


def test_the_guide_to_frameworks_with_fastapi(
    run: Run, clock: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = web(in_fastapi(run, the_guard(run, monkeypatch)).app)

    assert client.get("/me").json() == {"session": "unverified"}
    assert client.post("/api-keys").status_code == 401
    assert client.post("/login").json() == {"ok": True}
    assert client.get("/me").json() == {"session": "trusted"}
    assert client.post("/api-keys").status_code == 200
    clock.now += 601
    assert client.post("/api-keys").status_code == 403
    assert client.get("/me", headers={"user-agent": "Another/1.0"}).status_code == 401
    assert client.get("/me").json() == {"session": "unverified"}


def test_the_guide_to_frameworks_with_flask(
    run: Run, clock: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = in_flask(run, the_guard(run, monkeypatch))
    page.app.secret_key = KEY
    client = page.app.test_client()

    assert client.post("/api-keys").status_code == 401
    assert client.post("/login").json == {"ok": True}
    assert client.post("/api-keys").json == {"subject": "7"}
    clock.now += 601
    assert client.post("/api-keys").status_code == 403
    answer = client.post("/api-keys", headers={"user-agent": "Another/1.0"})
    assert (answer.status_code, answer.headers["Location"]) == (303, "/login")


def test_the_guide_to_any_other_framework(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    example = read("docs/frameworks.md")[3]
    request = {"user_id": "7", "email": "ada@example.com", "peer_address": "203.0.113.5"}
    session: dict[str, object] = {}
    guard = the_guard(run, monkeypatch)

    page = run(example, guard=guard, session=session, user_agent_header="Browser/1.0", **request)
    assert page.verdict.ok and page.request_evidence.trusted and guard.has_state(session)
    later = part(example, "# On every request")
    client = page.ClientContext(remote_addr="203.0.113.9", user_agent="Browser/1.0")
    names = {"guard": guard, "session": session, "identity": page.identity, "client": client}
    assert not run(later, **names).verdict.ok
    assert session == {}


def test_the_guide_to_sessions_in_another_framework(run: Run) -> None:
    engine, end = read("docs/sessions.md")[10:12]
    guard = run(
        engine,
        name="guard",
        KEY=KEY,
        RedisSessionRegistry=InMemorySessionRegistry,
        describe_device=str.upper,
    ).guard
    page = in_fastapi(run, guard, end)

    phone, laptop = web(page.app, "Phone/1.0"), web(page.app, "Laptop/1.0")
    for client in (phone, laptop):
        assert client.post("/login").status_code == 200
    records = {record.client_label: record.session_identifier for record in guard.sessions("7")}
    assert records.keys() == {"PHONE/1.0", "LAPTOP/1.0"}
    url = f"/sessions/{records['PHONE/1.0']}/end"
    assert laptop.post(url).json() == {"ended": True}
    assert laptop.post(url).json() == {"ended": False}
    assert phone.get("/me").status_code == 401 and laptop.get("/me").status_code == 200
    assert phone.post(url).status_code == 401


# -- step-up and impersonation ------------------------------------------------


@pytest.fixture
def accounts(run: Run, start: object) -> Any:
    """The application of the step-up guide: its middleware and its views."""

    middleware, _, verify, payout, *_ = read("docs/step-up.md")
    kept = run(middleware, name="accounts.middleware").AccountSessionMiddleware
    views = run(
        verify,
        payout,
        name="accounts.views",
        code_is_valid=lambda user, code: code == "123456",
        replace=BODY,
    )
    return SimpleNamespace(middleware=kept, verify=views.verify, approve=views.approve_payout)


def test_the_guide_to_step_up_in_django(
    run: Run, serve: Serve, ada: User, accounts: Any, clock: SimpleNamespace
) -> None:
    said: list[SessionAssurance] = []

    def establish(request: Any) -> HttpResponse:
        middleware = accounts.middleware(done)
        run(read("docs/step-up.md")[1], middleware=middleware, request=request, user=request.user)
        said.append(request.session_assurance)
        return done()

    serve(
        path("verify/", accounts.verify),
        path("payout/", accounts.approve),
        path("establish/", establish),
        path("methods/", lambda request: said.append(request.session_assurance) or done()),
        armor=("accounts.middleware.AccountSessionMiddleware",),
        **LONGER,
    )
    user_logged_in.connect(accounts.middleware.establish_on_login)

    client = browser()
    get(client, "/methods/")
    assert said[-1].authentication_methods == ("pwd",)
    assert get(client, "/payout/") == (302, "/verify/?next=/payout/")
    page = client.get("/verify/?next=/payout/")
    assert (page.status_code, page.content) == (200, b"The code, please.")
    wrong = client.post("/verify/?next=/payout/", {"code": "000000"})
    assert (wrong.status_code, wrong.content) == (400, b"That is not the code.")
    assert get(client, "/payout/")[0] == 302
    for asked, sent in (("/payout/", "/payout/"), ("https://elsewhere.example/", "/")):
        answer = client.post(f"/verify/?next={asked}", {"code": "123456"})
        assert (answer.status_code, answer["Location"]) == (302, sent)
    assert get(client, "/payout/") == (200, "")
    clock.now += 301
    assert get(client, "/payout/") == (302, "/verify/?next=/payout/")

    assert get(client, "/establish/") == get(client, "/methods/") == (200, "")
    assert said[-1].authentication_methods == ("otp", "pwd")
    middleware = accounts.middleware(done)
    keys = SimpleNamespace(backend="shop.backends.PasskeyBackend")
    assert middleware.get_authentication_methods(None, keys) == ["hwk"]
    assert middleware.get_authentication_methods(None, SimpleNamespace()) == ["pwd"]


def test_the_guide_to_step_up_with_allauth(
    run: Run, start: Callable[[ModuleType], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("allauth.account.middleware")
    from allauth.account import signals

    from session_armor.adapters.django import allauth as bridge

    config, others = read("docs/step-up.md")[4:6]
    changes = [getattr(signals, name) for name in bridge.PASSWORD_CHANGES]
    step = signals.authentication_step_completed
    for signal in (user_logged_in, signals.user_logged_in, step, *changes):
        monkeypatch.setattr(signal, "receivers", [])

    page = run(config)
    for name in page.MIDDLEWARE:
        import_string(name)
    start(page)
    assert all(signal.has_listeners() for signal in (user_logged_in, step, *changes))

    told: list[dict[str, Any]] = []
    connect = SimpleNamespace(
        PASSWORD_CHANGES=bridge.PASSWORD_CHANGES, connect=lambda **options: told.append(options)
    )
    run(others, session_armor_allauth=connect)
    [options] = told
    assert set(options["end_other_sessions_on"]) == set(bridge.CREDENTIAL_CHANGES)
    assert inspect.signature(bridge.connect).bind(**options)


def test_the_guide_to_step_up_with_fastapi(
    run: Run, clock: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = in_fastapi(run, the_guard(run, monkeypatch))
    app = page.FastAPI()
    app.add_middleware(
        page.SessionArmorMiddleware, guard=page.guard, identity_resolver=page.identity
    )
    app.add_middleware(page.SessionMiddleware, secret_key=KEY, https_only=True)
    signed_in = "    request.session.update(user_id=7, email='ada@example.com')\n"
    run(
        read("docs/step-up.md")[6],
        app=app,
        identity=ADA,
        identity_of=page.identity,
        replace={"    ...  # verify the password\n": signed_in},
    )
    client = web(app)

    assert client.post("/login").status_code == 200
    refused = client.post("/payouts/1/approve")
    assert refused.status_code == 403
    assert refused.json() == {"detail": "authentication_method_required"}
    assert client.post("/verify-code?code=123456").status_code == 200
    assert client.post("/payouts/1/approve").status_code == 200
    clock.now += 301
    assert client.post("/payouts/1/approve").json() == {"detail": "recent_authentication_required"}


def test_the_guide_to_step_up_with_flask(
    run: Run, clock: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = in_flask(run, the_guard(run, monkeypatch))
    page.app.secret_key = KEY
    example = read("docs/step-up.md")[7]
    calls = part(example, "armor.establish", "\n@app.post")
    names = {"armor": page.armor, "identity": ADA, "app": page.app}
    run(
        part(example, "@app.post"),
        replace={"(payout_id): ...": "(payout_id): return 'done'"},
        **names,
    )

    @page.app.post("/signs-in")
    def signs_in() -> str:
        page.session.update(user_id=7, email="ada@example.com")
        run(part(calls, "armor.establish", "armor.record"), **names)
        return "done"

    @page.app.post("/verifies")
    def verifies() -> str:
        run(part(calls, "armor.record"), **names)
        return "done"

    client = page.app.test_client()
    assert client.post("/signs-in").status_code == 200
    assert "authentication_method_required" in client.post("/payouts/1/approve").text
    assert client.post("/verifies").status_code == 200
    assert client.post("/payouts/1/approve").text == "done"
    clock.now += 301
    assert client.post("/payouts/1/approve").status_code == 403


def test_the_guide_to_step_up_on_the_record() -> None:
    reading, _, testing = read("docs/step-up.md")[8:]
    began, proven = 1767222000.0, 1767225600.0
    assurance = trusted_assurance(
        "7", age=proven - began, now=proven, authentication={"pwd": proven - began, "otp": 0}
    )
    lines = re.findall(r"(?m)^(assurance\.\S+) +# (.*)$", reading.source)

    said = {shown: value(expression, assurance=assurance) for expression, shown in lines}
    assert said == {
        str(assurance.authentication).replace("'", '"'): assurance.authentication,
        '("otp", "pwd")': ("otp", "pwd"),
        "when a method was last proven, or None": proven,
        "that method's time, or None": proven,
    }
    exec(testing.source, {})  # noqa: S102


def test_the_guide_to_impersonation_in_django(run: Run, serve: Serve, ada: User) -> None:
    staff = User.objects.create_superuser("staff")
    views, own = read("docs/impersonation.md")[:2]
    page = run(
        views, own, replace={"delete_account(request): ...": "delete_account(r): return done()"}
    )
    serve(
        path("login-as/<int:user_id>/", page.login_as),
        path("back/", page.back_to_myself),
        path("delete/", page.delete_account),
        SESSION_ARMOR_REQUIRE_ESTABLISH=True,
    )
    user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)

    def who(client: Client) -> tuple[str, str | None]:
        said = client.get("/me/").json()
        return said["user"], said["impersonator"]

    client, visitor = browser("staff"), browser("ada")
    assert visitor.post(f"/login-as/{staff.pk}/", {"ticket": "4711"}).status_code == 403
    assert visitor.post("/back/").status_code == 403
    assert client.get(f"/login-as/{ada.pk}/").status_code == 405
    answer = client.post(f"/login-as/{ada.pk}/", {"ticket": "ticket 4711"})
    assert (answer.status_code, answer["Location"]) == (302, "/")
    assert who(client) == ("ada", str(staff.pk)) and who(visitor) == ("ada", None)
    assert client.get("/delete/").status_code == client.post("/delete/").status_code == 403
    assert visitor.get("/delete/").status_code == 200
    answer = client.post("/back/")
    assert (answer.status_code, answer["Location"]) == (302, "/support/")
    assert who(client) == ("staff", None)


EVERYONE = {"7": ADA, "staff-1": STAFF}
SWITCH = {
    "staff_identity": STAFF,
    "staff_id": "staff-1",
    "customer_identity": ADA,
    "customer_id": "7",
}


def test_the_guide_to_impersonation_in_the_engine(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = part(read("docs/impersonation.md")[2], "# Any framework")
    guard, client = the_guard(run, monkeypatch), ClientContext("203.0.113.5", user_agent="B/1.0")
    session: dict[str, object] = {}
    guard.establish(session, STAFF, client)
    names = {"guard": guard, "session": session, "client": client, **SWITCH}

    run(part(calls, "guard.impersonate(", "verdict = "), **names)
    assert guard.evaluate(session, ADA, client).assurance.impersonator == "staff-1"
    verdict = run(part(calls, "verdict = "), **names).verdict
    assert verdict.ok and verdict.assurance.subject_identifier == "staff-1"


def test_the_guide_to_impersonation_in_starlette(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    routing = pytest.importorskip("starlette.routing")
    responses = pytest.importorskip("starlette.responses")
    example = part(read("docs/impersonation.md")[2], "from session_armor", "\n# Flask")
    imports = part(example, "from session_armor", "impersonate_session(request")
    guard = the_guard(run, monkeypatch)
    page = in_fastapi(run, guard)

    def switch(request: Any) -> Any:
        step, names = request.path_params["step"], {"request": request, **SWITCH}
        if step == "sign-in":
            request.session["user_id"] = "staff-1"
            page.establish_session(request, STAFF)
        elif step == "start":
            run(part(example, "from session_armor", "...\n"), **names)
        elif step == "end":
            run(imports, part(example, "verdict = "), **names)
        said = [request.state.session_assurance.impersonator, request.session["user_id"]]
        return responses.JSONResponse(said)

    app = page.FastAPI(routes=[routing.Route("/{step}", switch, methods=["POST"])])
    app.add_middleware(
        page.SessionArmorMiddleware,
        guard=guard,
        identity_resolver=lambda connection: EVERYONE.get(connection.session.get("user_id")),
    )
    app.add_middleware(page.SessionMiddleware, secret_key=KEY, https_only=True)

    browser = web(app)
    assert browser.post("/sign-in").json() == [None, "staff-1"]
    assert browser.post("/start").json()[1] == "7"
    assert browser.post("/look").json() == ["staff-1", "7"]
    assert browser.post("/end").json()[1] == "staff-1"
    assert browser.post("/look").json() == [None, "staff-1"]


def test_the_guide_to_impersonation_in_flask(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    flask = pytest.importorskip("flask")
    from session_armor.adapters.flask import FlaskSessionArmor

    example = read("docs/impersonation.md")[2]
    armor = FlaskSessionArmor(
        the_guard(run, monkeypatch),
        identity_resolver=lambda: EVERYONE.get(flask.session.get("user_id")),
    )
    app = flask.Flask(__name__)
    app.secret_key = KEY
    armor.init_app(app)
    names = {"armor": armor, **SWITCH}

    @app.post("/<step>")
    def switch(step: str) -> Any:
        if step == "sign-in":
            armor.establish(STAFF)
        elif step == "start":
            run(part(example, "armor.impersonate", "armor.end_"), **names)
        elif step == "end":
            run(part(example, "armor.end_", "\n# Any framework"), **names)
        if step != "look":
            flask.session["user_id"] = "7" if step == "start" else "staff-1"
        return [flask.g.session_assurance.impersonator, flask.session["user_id"]]

    browser = app.test_client()
    assert browser.post("/sign-in").json == [None, "staff-1"]
    assert browser.post("/start").json == [None, "7"]
    assert browser.post("/look").json == ["staff-1", "7"]
    assert browser.post("/end").json[1] == "staff-1"
    assert browser.post("/look").json == [None, "staff-1"]


# -- AccessGate ----------------------------------------------------------------


@pytest.fixture
def gate() -> Any:
    package = pytest.importorskip("access_gate")
    if not hasattr(package, "session_challenge"):
        pytest.skip("the examples need AccessGate 1.3 or later")
    pytest.importorskip("access_gate.adapters.django")
    return package


def decide(
    gate: Any,
    engine: Any,
    action: str,
    *roles: str,
    tenant: str = "acme",
    evidence: SessionAssurance | None = None,
) -> str | None:
    """Why this is refused, or None: what the session lacks, or that a policy says no."""

    said = trusted_assurance("7") if evidence is None else evidence
    decision = engine.authorize(
        gate.Subject("7", roles=roles, attributes={"tenant_id": "acme"}),
        action,
        gate.Resource("case", "c-1", {"tenant_id": tenant}),
        context={ASSURANCE_CONTEXT_KEY: said.to_authorization_context()},
    )
    return None if decision.allowed else decision.metadata.get("assurance_failure", "denied")


def test_the_engines_of_the_guides_with_access_gate(run: Run, gate: Any) -> None:
    readme = run(read(README)[10]).engine
    assert decide(gate, readme, "records.read", "records_reader") is None
    assert decide(gate, readme, "records.read") == "denied"
    nobody = SessionAssurance.unverified("unauthenticated")
    assert decide(gate, readme, "records.read", "records_reader", evidence=nobody) == "untrusted"

    guide = read("docs/access-gate-integration.md")
    run(guide[0])
    cases = run(guide[2]).engine
    assert decide(gate, cases, "case.read", "case_reader") is None
    assert decide(gate, cases, "case.read", "case_reader", tenant="globex") == "denied"
    exports = run(guide[2], guide[3]).engine
    old = trusted_assurance("7", age=901)
    loose = trusted_assurance("7", binding_factors=("user_agent",))
    assert decide(gate, exports, "case.read", "case_reader", evidence=old) is None
    for evidence, failure in (
        (None, None),
        (old, "session_too_old"),
        (loose, "binding_factor_required"),
    ):
        assert decide(gate, exports, "case.export", "case_reader", evidence=evidence) == failure

    observing = trusted_assurance("7", binding_factors=())
    everyone = gate.AuthenticatedPolicy()
    for policy, failure in (
        (gate.SessionAssurancePolicy(), "binding_required"),
        (value(guide[6].source, SessionAssurancePolicy=gate.SessionAssurancePolicy), None),
    ):
        engine = gate.AuthorizationEngine([policy, everyone])
        assert decide(gate, engine, "case.read", evidence=observing) == failure


@pytest.fixture
def one_clock(gate: Any, clock: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """A policy keeps the clock it was made with, so it gets the one that a test moves."""

    timed = functools.partial(gate.SessionAssurancePolicy, clock=lambda: clock.now)
    monkeypatch.setattr(gate, "SessionAssurancePolicy", timed)


def test_the_guide_to_access_gate_on_subjects(
    run: Run, serve: Serve, ada: User, gate: Any, of_a_provider: None
) -> None:
    from access_gate.adapters.django import DjangoAuthorizer

    resolver = read("docs/access-gate-integration.md")[1]
    policies = [gate.SessionAssurancePolicy(), gate.RolePolicy({"case_reader"})]
    engine = gate.AuthorizationEngine(policies)
    page = run(resolver, engine=engine, DjangoAuthorizer=DjangoAuthorizer)
    said: list[object] = []

    def ask(request: Any) -> HttpResponse:
        for authorizer in (page.authorizer, DjangoAuthorizer(engine)):
            decision = authorizer.check(request, "case.read")
            said.append(decision.allowed or decision.metadata.get("assurance_failure"))
        return done()

    serve(path("ask/", ask))
    ada.groups.add(Group.objects.create(name="case_reader"))
    assert get(browser(), "/ask/") == get(Client(), "/ask/") == (200, "")
    assert said == [True, "subject_mismatch", *["unauthenticated_subject"] * 2]


def test_the_guide_to_access_gate_on_challenges(
    run: Run,
    serve: Serve,
    ada: User,
    gate: Any,
    clock: SimpleNamespace,
    one_clock: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guide = read("docs/access-gate-integration.md")
    page = run(guide[2], guide[4], guide[5], replace=BODY)

    def verify(request: Any) -> HttpResponse:
        sessions.record_authentication(request, ["otp"])
        return page.approve_payout(request)

    serve(path("payouts/7/", page.approve_payout), path("verify/", verify), **LONGER)
    client = browser()
    assert get(client, "/payouts/7/?by=card") == (302, "/verify/?next=/payouts/7/%3Fby%3Dcard")
    assert get(client, "/verify/")[0] == 403  # The code is right, and the role is missing.
    monkeypatch.setattr(User, "access_gate_roles", ("treasurer",), raising=False)
    assert get(client, "/verify/") == get(client, "/payouts/7/") == (200, "")
    clock.now += 301
    assert get(client, "/payouts/7/") == (302, "/verify/?next=/payouts/7/")
    client.get("/sign-out/")
    assert get(client, "/payouts/7/") == (302, "/login/?next=/payouts/7/")


def test_the_guide_to_access_gate_on_long_requests(
    run: Run, serve: Serve, ada: User, gate: Any, clock: SimpleNamespace, one_clock: None
) -> None:
    from access_gate.adapters.django import DjangoAuthorizer, default_context_resolver

    policies = [gate.SessionAssurancePolicy(), gate.AuthenticatedPolicy()]
    engine = gate.AuthorizationEngine(policies)
    page = run(
        read("docs/access-gate-integration.md")[7],
        engine=engine,
        DjangoAuthorizer=DjangoAuthorizer,
        default_context_resolver=default_context_resolver,
        MySessionSecurity=SessionSecurityMiddleware,
    )
    said: list[object] = []

    def ask(request: Any) -> HttpResponse:
        clock.now += 31  # Longer than the evidence counts as fresh.
        for authorizer in (DjangoAuthorizer(engine), page.authorizer):
            decision = authorizer.check(request, "case.read")
            said.append(decision.allowed or decision.metadata.get("assurance_failure"))
        return done()

    serve(path("ask/", ask))
    assert get(browser(), "/ask/") == (200, "")
    assert said == ["stale_verification", True]


def test_the_guide_to_step_up_with_access_gate(run: Run, gate: Any) -> None:
    example = read("docs/step-up.md")[9]
    policy = part(example, "SessionAssurancePolicy(\n", "\ndecision = ").source
    assured = value(policy.strip(), SessionAssurancePolicy=gate.SessionAssurancePolicy)
    engine = gate.AuthorizationEngine([assured, gate.AuthenticatedPolicy()])
    evidence = trusted_assurance("7", age=60, authentication={"pwd": 60})
    context = {ASSURANCE_CONTEXT_KEY: evidence.to_authorization_context()}

    page = run(example, engine=engine, subject=gate.Subject("7"), context=context)

    shown = " ".join(re.findall(r"(?m)^# (.*)$", example.source))
    assert page.challenge == value(shown, SessionChallenge=gate.SessionChallenge)
    assert engine.authorize(gate.Subject("7"), "payout.read", context=context).allowed


# -- tests, settings and the example project ------------------------------------


def test_the_guide_to_testing(run: Run, serve: Serve, ada: User, rf: RequestFactory) -> None:
    evidence, methods, view, client, *_ = read("docs/testing.md")
    run(evidence, methods)
    billing = run(read(README)[8], name="billing", replace=BODY)
    run(view, export_billing=billing.export_billing).test_export_requires_a_recent_login(rf, ada)

    serve(path("billing/", billing.export_billing), SESSION_ARMOR_REQUIRE_ESTABLISH=True)
    run(client, user=ada)


def test_the_guide_to_testing_with_flask(run: Run) -> None:
    pytest.importorskip("flask")
    page = run(read("docs/testing.md")[6], name="session")
    app = in_flask(run, page.guard).app
    app.secret_key = KEY
    client = app.test_client()
    client.environ_base["HTTP_USER_AGENT"] = "test-client"

    assert client.post("/api-keys").status_code == 401
    with client.session_transaction() as session:
        session.update(page.session_data, email="user@example.com")
    assert client.post("/api-keys").json == {"subject": "user-42"}


def test_the_guide_to_testing_with_access_gate(run: Run, gate: Any, clock: SimpleNamespace) -> None:
    guide = read("docs/testing.md")
    policy = run(guide[7]).policy
    request = run(guide[5]).request
    assert policy.evaluate(request) is None
    clock.now += 31
    assert policy.evaluate(request).metadata["assurance_failure"] == "stale_verification"
    clock.now += 270
    assert policy.evaluate(run(guide[5]).request) is None


def test_the_guide_to_nist(run: Run, serve: Serve) -> None:
    level, compare = read("docs/nist-800-63b.md")
    said: list[tuple[object, ...]] = []
    run(compare, print=lambda *found: said.append(found))
    shown = " ".join(re.findall(r"(?m)^# (.*)$", compare.source))
    assert [" ".join(map(str, found)) for found in said] == [shown]

    named = {"session_armor.W021", "session_armor.W022", "session_armor.W023"}
    for chosen in ({}, settings_of(run(level)) | {"SESSION_ARMOR_IDLE_TIMEOUT": 7200}):
        serve(**chosen)
        found = {message.id for message in run_checks(include_deployment_checks=True)}
        assert found & named == (named if chosen else set())


def only_settings(example: Example) -> bool:
    """Whether nothing but settings is given a value in it."""

    body = [each for each in ast.parse(example.source).body if not isinstance(each, ast.Import)]
    names = [
        each.targets[0].id
        for each in body
        if isinstance(each, ast.Assign) and isinstance(each.targets[0], ast.Name)
    ]
    return bool(names) and len(names) == len(body) and all(name.isupper() for name in names)


SETTINGS = [each for each in examples([ROOT / README, *GUIDES]) if only_settings(each)]


@pytest.mark.parametrize("example", SETTINGS, ids=lambda example: example.at(1))
def test_the_settings_of_a_guide_are_accepted(
    example: Example, run: Run, serve: Serve, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With those that the guide has shown before them."""

    chosen: dict[str, Any] = {}
    for each in SETTINGS:
        if each.document == example.document and each.line <= example.line:
            for name in re.findall(r'os\.environ\["(\w+)"\]', each.source):
                monkeypatch.setenv(name, "a-long-secret-" * 4)
            chosen |= settings_of(run(each, SECRET_KEY=KEY))
    ours = {name for name in chosen if name.startswith("SESSION_ARMOR_")}
    assert ours <= set(REFERENCE["settings"])

    # A reader has more in these, for which there is a comment in the example.
    for name in ("INSTALLED_APPS", "MIDDLEWARE"):
        chosen.pop(name, None)
    serve(**chosen)
    assert [message.id for message in run_checks() if message.is_serious()] == []


def test_the_walk_through_shows_what_the_example_project_has() -> None:
    """examples/notes/README.md, whose lines are broken in other places."""

    project = ROOT / "examples" / "notes"
    known: set[str] = set()
    views: dict[str, tuple[list[str], list[str]]] = {}
    for file in project.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(node, ast.expr | ast.stmt):
                known.add(ast.dump(node))
            if isinstance(node, ast.FunctionDef):
                views[node.name] = shape(node)

    for example in read("examples/notes/README.md"):
        for node in ast.parse(textwrap.dedent(example.source)).body:
            if isinstance(node, ast.FunctionDef):
                decorators, arguments = views[node.name]
                shown, named = shape(node)
                assert set(shown) <= set(decorators) and named == arguments, example.at(1)
                continue
            each = node.value if isinstance(node, ast.Expr) else node
            parts = each.elts if isinstance(each, ast.Tuple) else [each]
            assert all(ast.dump(one) in known for one in parts), example.at(node.lineno)


def shape(function: ast.FunctionDef) -> tuple[list[str], list[str]]:
    return (
        [ast.dump(each) for each in function.decorator_list],
        [each.arg for each in function.args.args],
    )
