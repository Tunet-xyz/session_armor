"""Session records in the Django adapter: listing, ending, the limit, the database."""

from __future__ import annotations

import io
import json
import logging
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.contrib.auth.signals import user_logged_out
from django.core.management import call_command
from django.core.management.base import CommandError
from django.http import HttpResponse
from django.test import RequestFactory, override_settings

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor.adapters.django import SessionSecurityMiddleware, checks, sessions
from session_armor.adapters.django.registry.models import SessionEntry
from session_armor.adapters.django.registry.store import DatabaseSessionRegistry
from session_armor.adapters.django.session import _registry_from_path, _session_ledger
from session_armor.registry import InMemorySessionRegistry, SessionLimitExceeded, SessionRecord

KEY = "k" * 32
DB_REGISTRY = "session_armor.adapters.django.registry.store.DatabaseSessionRegistry"
NOW = 1_000_000.0


class FakeUser:
    is_authenticated = True

    def __init__(self, sub: str = "alice") -> None:
        self.sub = sub
        self.email = f"{sub}@example.com"


class FakeSession(dict):
    def cycle_key(self) -> None:
        self["_cycled"] = True

    def flush(self) -> None:
        self.clear()


@pytest.fixture(autouse=True)
def _sessions_are_bound_at_login():
    # A registry requires it; a test of the refusal turns it off again.
    with override_settings(SESSION_ARMOR_REQUIRE_ESTABLISH=True):
        yield


def ok(_request):
    return HttpResponse("OK")


def request_for(user: FakeUser, *, session=None, ip: str = "10.0.0.1", agent: str = "Laptop/1.0"):
    request = RequestFactory().get("/")
    request.user = user
    request.session = FakeSession() if session is None else session
    request.META["REMOTE_ADDR"] = ip
    request.META["HTTP_USER_AGENT"] = agent
    return request


def at(now: float):
    return patch("session_armor.adapters.django.session.time.time", return_value=now)


def sign_in(user: FakeUser, *, now: float = NOW, **client):
    request = request_for(user, **client)
    with at(now):
        SessionSecurityMiddleware(ok).establish(request)
    return request.session


def visit(user: FakeUser, session, *, now: float = NOW + 1, **client):
    request = request_for(user, session=session, **client)
    with at(now):
        response = SessionSecurityMiddleware(ok)(request)
    return request, response


@pytest.fixture
def registry():
    store = InMemorySessionRegistry()
    with override_settings(SESSION_ARMOR_REGISTRY=store, SESSION_ARMOR_STATE_KEY=KEY):
        yield store


# -- the middleware with a registry -------------------------------------------


def test_a_sign_in_is_recorded_and_the_request_is_trusted(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)

    request, response = visit(alice, session)

    (stored,) = registry.records("alice")
    assert response.status_code == 200 and request.session_assurance.trusted
    assert stored.session_identifier == request.session_assurance.session_identifier
    assert stored.client_label == "Laptop/1.0"
    assert "10.0.0.1" not in repr(stored)


def test_ending_one_session_refuses_it_and_keeps_the_other(registry) -> None:
    alice = FakeUser()
    laptop = sign_in(alice)
    phone = sign_in(alice, ip="10.0.0.2", agent="Phone/1.0")
    request, _ = visit(alice, laptop)
    with at(NOW + 1):
        phone_id = next(
            item.session_identifier
            for item in sessions.session_records(request)
            if item.client_label == "Phone/1.0"
        )

    assert sessions.end_session(request, phone_id) is True
    assert sessions.end_session(request, phone_id) is False

    ended, response = visit(alice, phone, ip="10.0.0.2", agent="Phone/1.0")
    assert response.status_code == 302
    assert ended.session_assurance.reason == "session_ended"
    assert visit(alice, laptop)[1].status_code == 200


def test_a_user_cannot_end_another_users_session(registry) -> None:
    alice, bob = FakeUser("alice"), FakeUser("bob")
    alices = sign_in(alice)
    bobs = sign_in(bob, ip="10.0.0.2")
    bobs_id = registry.records("bob")[0].session_identifier

    request, _ = visit(alice, alices)

    assert sessions.end_session(request, bobs_id) is False
    assert visit(bob, bobs, ip="10.0.0.2")[1].status_code == 200


def test_end_other_sessions_keeps_this_one_and_end_all_does_not(registry) -> None:
    alice = FakeUser()
    laptop = sign_in(alice)
    phone = sign_in(alice, ip="10.0.0.2", agent="Phone/1.0")
    request, _ = visit(alice, laptop)

    assert sessions.current_session_identifier(request) == (
        request.session_assurance.session_identifier
    )
    assert sessions.end_other_sessions(request) == 1
    assert visit(alice, laptop)[1].status_code == 200
    assert visit(alice, phone, ip="10.0.0.2", agent="Phone/1.0")[1].status_code == 302

    assert sessions.end_all_sessions(alice) == 1
    assert visit(alice, laptop)[1].status_code == 302


def test_end_other_sessions_needs_an_established_session(registry) -> None:
    with pytest.raises(ValueError, match="no established session"):
        sessions.end_other_sessions(request_for(FakeUser()))


def test_the_helpers_accept_only_the_middleware_class(registry) -> None:
    request = request_for(FakeUser())

    with pytest.raises(TypeError, match="SessionSecurityMiddleware or a subclass"):
        sessions.session_records(request, middleware=object)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="no subject identifier"):
        sessions.end_all_sessions(object())


def test_a_subclass_supplies_the_label_and_the_subject(registry) -> None:
    class Custom(SessionSecurityMiddleware):
        def get_client_label(self, request) -> str:
            return "Work laptop"

    request = request_for(FakeUser())
    with at(NOW):
        Custom(ok).establish(request)

    with at(NOW + 1):
        (stored,) = sessions.session_records(request, middleware=Custom)
    assert stored.client_label == "Work laptop"


def test_a_label_that_is_not_text_is_stored_as_empty(registry) -> None:
    class Odd(SessionSecurityMiddleware):
        def get_client_label(self, request):  # type: ignore[no-untyped-def]
            return None

    request = request_for(FakeUser())
    with at(NOW):
        Odd(ok).establish(request)

    assert registry.records("alice")[0].client_label == ""


def test_signing_in_again_on_the_same_session_keeps_one_record(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)
    request = request_for(alice, session=session)
    with at(NOW + 5):
        SessionSecurityMiddleware(ok).establish(request)

    assert len(registry.records("alice")) == 1
    assert visit(alice, session, now=NOW + 6)[1].status_code == 200


def test_an_idle_session_is_no_longer_listed(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)

    _, response = visit(alice, session, now=NOW + 1_801)

    assert response.status_code == 302
    # Left to expire by its own last-seen time (idle + touch interval + skew).
    with at(NOW + 1_801):
        assert len(SessionSecurityMiddleware(ok).list_sessions(alice)) == 1
    with at(NOW + 1_800 + 60 + 60 + 1):
        assert SessionSecurityMiddleware(ok).list_sessions(alice) == ()
    assert registry.records("alice") == ()


def test_a_session_past_its_absolute_timeout_loses_its_record(registry) -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_ABSOLUTE_TIMEOUT=3_600, SESSION_ARMOR_IDLE_TIMEOUT=3_000):
        session = sign_in(alice)
        _, response = visit(alice, session, now=NOW + 3_601)

    assert response.status_code == 302
    assert registry.records("alice") == ()


def test_a_stale_copy_of_a_cookie_session_cannot_end_the_live_session(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)
    stale = FakeSession(session)
    for step in range(1, 4):
        assert visit(alice, session, now=NOW + step * 900)[1].status_code == 200

    replayed, _ = visit(alice, stale, now=NOW + 2_701)

    assert replayed.session_assurance.reason == "idle_timeout"
    assert visit(alice, session, now=NOW + 2_702)[1].status_code == 200


def test_a_copied_session_that_fails_its_binding_is_ended_for_every_copy(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)
    stolen = FakeSession(session)

    thief, _ = visit(alice, stolen, ip="203.0.113.9", agent="Other/9")
    owner, response = visit(alice, session)

    assert thief.session_assurance.reason == "fingerprint_mismatch"
    assert owner.session_assurance.reason == "session_ended" and response.status_code == 302


def test_logout_removes_the_record(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)
    request = request_for(alice, session=session)

    user_logged_out.connect(SessionSecurityMiddleware.forget_on_logout)
    try:
        user_logged_out.send(sender=FakeUser, request=request, user=alice)
    finally:
        user_logged_out.disconnect(SessionSecurityMiddleware.forget_on_logout)

    assert registry.records("alice") == ()
    # Nothing to do, and never an error, for a logout it cannot use.
    SessionSecurityMiddleware.forget_on_logout(request=None, user=alice)
    SessionSecurityMiddleware.forget_on_logout(request=request, user=None)
    SessionSecurityMiddleware.forget_on_logout(request=object(), user=alice)


def test_logout_without_a_registry_does_nothing() -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY):
        session = sign_in(alice)
        SessionSecurityMiddleware.forget_on_logout(
            request=request_for(alice, session=session), user=alice
        )
        assert "_sa_nonce" in session


def test_refresh_assurance_withdraws_trust_from_an_ended_session(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)
    request, _ = visit(alice, session)
    sessions.end_all_sessions(alice)

    with at(NOW + 2):
        evidence = SessionSecurityMiddleware(ok).refresh_assurance(request)

    assert evidence is not None and evidence.reason == "session_ended"


def test_the_engine_and_the_middleware_share_one_registry(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True), registry=registry
    )
    identity = SessionIdentity("alice", ("alice", "alice@example.com"))
    client = ClientContext(remote_addr="10.0.0.1", user_agent="Laptop/1.0")

    assert engine.evaluate(dict(session), identity, client, now=NOW + 1).ok
    assert engine.end_all_sessions("alice") == 1
    assert visit(alice, session, now=NOW + 2)[0].session_assurance.reason == "session_ended"


# -- the limit ----------------------------------------------------------------


def test_the_limit_ends_the_stalest_session_and_audits_it(registry, caplog) -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_MAX_SESSIONS=1):
        laptop = sign_in(alice)
        with caplog.at_level(logging.INFO, logger="security.audit"):
            phone = sign_in(alice, now=NOW + 10, ip="10.0.0.2", agent="Phone/1.0")

        assert visit(alice, laptop, now=NOW + 11)[0].session_assurance.reason == "session_ended"
        assert (
            visit(alice, phone, now=NOW + 11, ip="10.0.0.2", agent="Phone/1.0")[1].status_code
            == 200
        )

    event = json.loads(caplog.records[0].getMessage().split(" ", 1)[1])
    assert event["event"] == "session.ended" and event["reason"] == "session_limit"
    assert event["uid"] == "alice" and len(event["sid"]) == 16


def test_the_refuse_action_rejects_the_new_sign_in(registry) -> None:
    alice = FakeUser()
    with override_settings(
        SESSION_ARMOR_MAX_SESSIONS=1, SESSION_ARMOR_SESSION_LIMIT_ACTION="refuse"
    ):
        laptop = sign_in(alice)
        second = request_for(alice, ip="10.0.0.2", agent="Phone/1.0")
        with at(NOW + 1), pytest.raises(SessionLimitExceeded):
            SessionSecurityMiddleware(ok).establish(second)
        assert "_sa_nonce" not in second.session

        # A session that was never bound at login is refused, never bound.
        unbound, response = visit(alice, FakeSession(), ip="10.0.0.2", agent="Phone/1.0")
        assert unbound.session_assurance.reason == "session_not_established"
        assert response.status_code == 302
        assert visit(alice, laptop)[1].status_code == 200


def test_the_login_receiver_does_not_fail_the_login_when_the_limit_refuses(
    registry, caplog
) -> None:
    alice = FakeUser()
    with override_settings(
        SESSION_ARMOR_MAX_SESSIONS=1, SESSION_ARMOR_SESSION_LIMIT_ACTION="refuse"
    ):
        sign_in(alice)
        second = request_for(alice, ip="10.0.0.2")
        with caplog.at_level(logging.WARNING, logger="session_armor.session"), at(NOW + 1):
            SessionSecurityMiddleware.establish_on_login(request=second, user=alice)

    assert "_sa_nonce" not in second.session
    assert "could not establish the session at login" in caplog.text


# -- settings -----------------------------------------------------------------


@pytest.mark.parametrize(
    "settings",
    [
        {"SESSION_ARMOR_MAX_SESSIONS": 2},
        {"SESSION_ARMOR_REGISTRY": ""},
        {"SESSION_ARMOR_REGISTRY": 5},
        {"SESSION_ARMOR_REGISTRY": "no.such.module.Registry"},
        {"SESSION_ARMOR_REGISTRY": "session_armor.registry.SessionRecord"},
        {"SESSION_ARMOR_REGISTRY": "session_armor.registry.MAX_CLIENT_LABEL"},
        {
            "SESSION_ARMOR_REGISTRY": "session_armor.registry.InMemorySessionRegistry",
            "SESSION_ARMOR_MAX_SESSIONS": 0,
        },
        {
            "SESSION_ARMOR_REGISTRY": "session_armor.registry.InMemorySessionRegistry",
            "SESSION_ARMOR_SESSION_LIMIT_ACTION": "block",
        },
        {"SESSION_ARMOR_BIND_IPV6_PREFIX": 32},
        {"SESSION_ARMOR_BIND_IPV4_PREFIX": "24"},
    ],
)
def test_invalid_settings_raise_on_a_request_and_are_reported_by_the_check(settings) -> None:
    _registry_from_path.cache_clear()
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, MIDDLEWARE=MIDDLEWARE, **settings):
        with pytest.raises(SessionConfigurationError):
            visit(FakeUser(), FakeSession())
        errors = [
            message for message in checks.check_configuration() if message.id.endswith("E001")
        ]
        assert len(errors) == 1


def test_a_dotted_path_names_one_registry_for_the_process() -> None:
    _registry_from_path.cache_clear()
    path = "session_armor.registry.InMemorySessionRegistry"
    with override_settings(SESSION_ARMOR_REGISTRY=path, SESSION_ARMOR_STATE_KEY=KEY):
        alice = FakeUser()
        session = sign_in(alice)
        # A second request sees the record the first one stored.
        assert visit(alice, session)[1].status_code == 200
        assert len(_registry_from_path(path).records("alice")) == 1
    _registry_from_path.cache_clear()


def test_registry_methods_need_the_setting() -> None:
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY):
        with pytest.raises(SessionConfigurationError, match="SESSION_ARMOR_REGISTRY"):
            sessions.session_records(request_for(FakeUser()))


MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
]


class ExemptingMiddleware(SessionSecurityMiddleware):
    exempt_paths = ("/accounts/logout/",)


def test_the_deploy_check_warns_about_an_in_memory_registry_only() -> None:
    def ids(**settings) -> set[str]:
        with override_settings(SESSION_ARMOR_STATE_KEY=KEY, MIDDLEWARE=MIDDLEWARE, **settings):
            return {message.id for message in checks.check_deployment()}

    memory = "session_armor.registry.InMemorySessionRegistry"
    assert "session_armor.W018" in ids(SESSION_ARMOR_REGISTRY=memory)
    assert "session_armor.W018" in ids(SESSION_ARMOR_REGISTRY=InMemorySessionRegistry())
    assert "session_armor.W018" not in ids(SESSION_ARMOR_REGISTRY=DB_REGISTRY)
    assert "session_armor.W018" not in ids()


def test_signed_cookie_sessions_with_a_registry_are_not_flagged_as_unrevocable() -> None:
    cookies = "django.contrib.sessions.backends.signed_cookies"

    def found(armor: str = MIDDLEWARE[2], **settings) -> str:
        with override_settings(
            SESSION_ARMOR_STATE_KEY=KEY,
            SESSION_ENGINE=cookies,
            MIDDLEWARE=[*MIDDLEWARE[:2], armor],
            **settings,
        ):
            messages = checks.check_deployment()
        return " ".join(item.msg for item in messages if item.id == "session_armor.W014")

    assert "keeps working after sign-out" in found()
    # The middleware notices a sign-out itself, except on a path it does not look at.
    assert found(SESSION_ARMOR_REGISTRY=DB_REGISTRY) == ""
    exempting = f"{__name__}.ExemptingMiddleware"
    assert "on an exempt path" in found(exempting, SESSION_ARMOR_REGISTRY=DB_REGISTRY)

    user_logged_out.connect(ExemptingMiddleware.forget_on_logout)
    try:
        assert found(exempting, SESSION_ARMOR_REGISTRY=DB_REGISTRY) == ""
        assert "keeps working after sign-out" in found(exempting)
    finally:
        user_logged_out.disconnect(ExemptingMiddleware.forget_on_logout)
    assert "on an exempt path" in found(exempting, SESSION_ARMOR_REGISTRY=DB_REGISTRY)


# -- network binding ----------------------------------------------------------


def test_an_ipv6_client_keeps_its_session_inside_its_network() -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_BIND_IPV6_PREFIX=64):
        session = sign_in(alice, ip="2001:db8:1:2:aaaa::1")

        assert visit(alice, session, ip="2001:db8:1:2:bbbb::9")[1].status_code == 200
        moved, response = visit(alice, session, ip="2001:db8:1:3::1")

    assert moved.session_assurance.reason == "fingerprint_mismatch"
    assert response.status_code == 302


def test_the_default_still_binds_to_the_exact_address() -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY):
        session = sign_in(alice, ip="2001:db8:1:2::10")

        moved, _ = visit(alice, session, ip="2001:db8:1:2::11")

    assert moved.session_assurance.reason == "fingerprint_mismatch"


def test_exact_bindings_survive_the_switch_to_a_network_and_are_re_signed() -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY):
        session = sign_in(alice, ip="2001:db8:1:2::10")
        untouched = FakeSession(session)
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_BIND_IPV6_PREFIX=64):
        # Not yet re-signed: only the address it was bound to is accepted.
        early, _ = visit(alice, untouched, ip="2001:db8:1:2::99")
        assert early.session_assurance.reason == "fingerprint_mismatch"

        assert visit(alice, session, ip="2001:db8:1:2::10")[1].status_code == 200
        assert visit(alice, session, now=NOW + 2, ip="2001:db8:1:2::99")[1].status_code == 200


def test_the_engine_and_the_middleware_agree_on_a_network_binding() -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_BIND_IPV4_PREFIX=24):
        session = sign_in(alice, ip="203.0.113.7")
    engine = SessionGuard(SessionArmorConfig(state_key=KEY, bind_ipv4_prefix=24))
    identity = SessionIdentity("alice", ("alice", "alice@example.com"))

    inside = ClientContext(remote_addr="203.0.113.200", user_agent="Laptop/1.0")
    outside = ClientContext(remote_addr="203.0.114.7", user_agent="Laptop/1.0")
    assert engine.evaluate(dict(session), identity, inside, now=NOW + 1).ok
    assert engine.evaluate(dict(session), identity, outside, now=NOW + 1).violation == (
        "fingerprint_mismatch"
    )


# -- the database registry ----------------------------------------------------


def record(identifier: str = "s1", subject: str = "alice", **changes) -> SessionRecord:
    values = {
        "subject": subject,
        "session_identifier": identifier,
        "established_at": NOW,
        "last_seen_at": NOW,
    }
    values.update(changes)
    return SessionRecord(**values)


@pytest.mark.django_db
def test_the_database_registry_stores_touches_lists_and_removes() -> None:
    store = DatabaseSessionRegistry()
    store.add(record("s1", ip_hash="ab12", client_label="Laptop"))
    store.add(record("s2", last_seen_at=NOW + 50))
    store.add(record("s9", subject="bob"))
    store.add(record("s1", ip_hash="ab12", client_label="Laptop again"))  # replaces

    assert store.get("alice", "s1") == record("s1", ip_hash="ab12", client_label="Laptop again")
    assert store.get("alice", "s9") is None and store.get("bob", "s9") == record(
        "s9", subject="bob"
    )
    assert [item.session_identifier for item in store.records("alice")] == ["s2", "s1"]

    store.touch("alice", "s1", NOW + 30)
    store.touch("alice", "s1", NOW + 10)  # never backwards
    store.touch("alice", "missing", NOW + 30)  # never creates
    assert store.get("alice", "s1").last_seen_at == NOW + 30
    assert SessionEntry.objects.count() == 3

    assert store.remove("alice", "s1") is True
    assert store.remove("alice", "s1") is False
    assert store.remove("bob", "s2") is False
    assert str(SessionEntry.objects.get(session_identifier="s2")) == "alice (s2)"
    with pytest.raises(TypeError):
        store.add("nope")  # type: ignore[arg-type]
    for using in ("", 5):
        with pytest.raises(TypeError):
            DatabaseSessionRegistry(using=using)  # type: ignore[arg-type]
    assert DatabaseSessionRegistry(using="default").get("alice", "s2") is not None


@pytest.mark.django_db
def test_the_middleware_works_end_to_end_with_the_database_registry() -> None:
    _registry_from_path.cache_clear()
    alice = FakeUser()
    with override_settings(
        SESSION_ARMOR_REGISTRY=DB_REGISTRY,
        SESSION_ARMOR_STATE_KEY=KEY,
        SESSION_ARMOR_MAX_SESSIONS=2,
    ):
        laptop = sign_in(alice)
        phone = sign_in(alice, now=NOW + 1, ip="10.0.0.2", agent="Phone/1.0")
        tablet = sign_in(alice, now=NOW + 2, ip="10.0.0.3", agent="Tablet/1.0")

        assert SessionEntry.objects.filter(subject="alice").count() == 2
        assert visit(alice, laptop, now=NOW + 3)[0].session_assurance.reason == "session_ended"
        assert (
            visit(alice, phone, now=NOW + 3, ip="10.0.0.2", agent="Phone/1.0")[1].status_code == 200
        )

        # Deleting a row, as the admin does, ends that session.
        SessionEntry.objects.filter(client_label="Tablet/1.0").delete()
        assert (
            visit(alice, tablet, now=NOW + 4, ip="10.0.0.3", agent="Tablet/1.0")[
                0
            ].session_assurance.reason
            == "session_ended"
        )
    _registry_from_path.cache_clear()


@pytest.mark.django_db
def test_prune_deletes_only_records_of_sessions_that_are_over() -> None:
    _registry_from_path.cache_clear()
    store = DatabaseSessionRegistry()
    now = 2_000_000.0
    store.add(record("live", established_at=now - 100, last_seen_at=now - 10))
    # Idle for longer than the idle timeout, the touch interval and the clock
    # skew together (1800 + 60 + 60): certainly over.
    store.add(record("idle", established_at=now - 5_000, last_seen_at=now - 1_921))
    # Inside that margin: another server may still be serving it.
    store.add(record("maybe", established_at=now - 5_000, last_seen_at=now - 1_900))
    store.add(record("ancient", established_at=now - 30_000, last_seen_at=now - 10))
    out = io.StringIO()

    with override_settings(SESSION_ARMOR_REGISTRY=DB_REGISTRY, SESSION_ARMOR_STATE_KEY=KEY):
        with patch(
            "session_armor.adapters.django.registry.management.commands."
            "prune_session_records.time.time",
            return_value=now,
        ):
            call_command("prune_session_records", stdout=out)

    assert out.getvalue() == "Deleted 2 session record(s).\n"
    assert sorted(entry.session_identifier for entry in SessionEntry.objects.all()) == [
        "live",
        "maybe",
    ]
    _registry_from_path.cache_clear()


class _KeepsEverything:
    """A registry of an application, over a store that never forgets."""

    def __init__(self) -> None:
        self.asked: list[dict[str, float]] = []

    def add(self, record) -> None: ...
    def get(self, subject, session_identifier): ...
    def touch(self, subject, session_identifier, seen_at) -> None: ...
    def remove(self, subject, session_identifier): ...
    def records(self, subject): ...


class _ForgetsWhenAsked(_KeepsEverything):
    def prune(self, *, established_before: float, last_seen_before: float) -> int:
        self.asked.append(
            {"established_before": established_before, "last_seen_before": last_seen_before}
        )
        return 7


def test_a_store_whose_records_expire_learns_when_from_the_settings() -> None:
    now = 2_000_000.0
    seen = record("a", established_at=now, last_seen_at=now)
    late = record("b", established_at=now, last_seen_at=now + 28_000)

    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_REGISTRY=_KeepsEverything()):
        assert sessions.record_expires_at(seen) == now + 1_800 + 60 + 60
        assert sessions.record_expires_at(late) == now + 28_800 + 60
        with override_settings(
            SESSION_ARMOR_IDLE_TIMEOUT=300,
            SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL=10,
            SESSION_ARMOR_CLOCK_SKEW=0,
        ):
            assert sessions.record_expires_at(seen) == now + 310
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY):
        with pytest.raises(SessionConfigurationError, match="SESSION_ARMOR_REGISTRY"):
            sessions.record_expires_at(seen)


def test_old_records_in_memory_are_looked_for_once_a_minute(monkeypatch) -> None:
    registry = InMemorySessionRegistry()
    looked: list[float] = []
    monkeypatch.setattr(registry, "prune", lambda **limits: looked.append(1) or 0)
    with override_settings(
        SESSION_ARMOR_STATE_KEY=KEY,
        SESSION_ARMOR_REGISTRY=registry,
        SESSION_ARMOR_REQUIRE_ESTABLISH=True,
    ):
        for _ in range(5):
            # The settings are read anew each time; the registry stays.
            _session_ledger().add(record("a"), 2_000_000.0)

    assert len(looked) == 1


def test_prune_works_with_any_registry_that_can_delete_old_records(capsys) -> None:
    registry = _ForgetsWhenAsked()
    before = time.time()

    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_REGISTRY=registry):
        call_command("prune_session_records")

    assert capsys.readouterr().out == "Deleted 7 session record(s).\n"
    [asked] = registry.asked
    assert asked["established_before"] == pytest.approx(before - 28_800 - 60, abs=30)
    assert asked["last_seen_before"] == pytest.approx(before - 1_800 - 60 - 60, abs=30)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({}, "not set"),
        # Another process's memory: "Deleted 0" would say that all is well.
        ({"SESSION_ARMOR_REGISTRY": InMemorySessionRegistry()}, "memory of each server process"),
        ({"SESSION_ARMOR_REGISTRY": _KeepsEverything()}, "has no prune"),
    ],
)
def test_prune_says_why_it_cannot_delete_old_records(options, message) -> None:
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, **options):
        with pytest.raises(CommandError, match=message):
            call_command("prune_session_records")


class ReplicaRouter:
    """Reads go to a replica that lags, as many projects configure it."""

    def db_for_read(self, model, **hints):
        raise AssertionError("session records were read from a replica")

    def db_for_write(self, model, **hints):
        return "default"

    def allow_relation(self, *args, **hints):
        return True


@pytest.mark.django_db
def test_records_are_read_from_the_database_they_are_written_to() -> None:
    store = DatabaseSessionRegistry()
    name = "a" * 64

    with override_settings(DATABASE_ROUTERS=[ReplicaRouter()]):
        store.add(record(name))
        assert store.get("alice", name) is not None
        store.touch("alice", name, NOW + 5)
        assert [entry.last_seen_at for entry in store.records("alice")] == [NOW + 5]
        # A replica that lags would show an ended session as live.
        assert store.remove("alice", name) is True
        assert store.get("alice", name) is None
        assert store.prune(established_before=NOW, last_seen_before=NOW) == 0


@pytest.mark.django_db
def test_an_alias_given_to_the_store_is_used_as_it_is() -> None:
    store = DatabaseSessionRegistry(using="default")

    with override_settings(DATABASE_ROUTERS=[ReplicaRouter()]):
        store.add(record("a" * 64))
        assert len(store.records("alice")) == 1


@pytest.mark.django_db
def test_the_admin_is_read_only_and_can_delete() -> None:
    from django.conf import settings

    installed = [*settings.INSTALLED_APPS, "django.contrib.messages", "django.contrib.admin"]
    with override_settings(INSTALLED_APPS=installed):
        from django.contrib import admin

        from session_armor.adapters.django.registry.admin import SessionEntryAdmin

        DatabaseSessionRegistry().add(record("a" * 64, client_label="Laptop"))
        entry = SessionEntry.objects.get()
        # The admin app found the module by itself.
        model_admin = admin.site._registry[SessionEntry]
        request = RequestFactory().get("/")

        assert isinstance(model_admin, SessionEntryAdmin)
        assert model_admin.has_add_permission(request) is False
        assert model_admin.has_change_permission(request, entry) is False
        assert model_admin.short_identifier(entry) == "a" * 16
        assert model_admin.established(entry).timestamp() == NOW
        assert model_admin.last_seen(entry).timestamp() == NOW
        # A link's date is when the impersonation ends, not when anyone was seen.
        link = SessionEntry(
            subject="session-armor:impersonated:" + "0" * 64,
            session_identifier="b" * 64,
            established_at=NOW,
            last_seen_at=NOW + 900,
        )
        assert model_admin.last_seen(link) is None


@pytest.mark.django_db
def test_deleting_records_in_the_admin_is_audited(caplog) -> None:
    from django.conf import settings

    installed = [*settings.INSTALLED_APPS, "django.contrib.messages", "django.contrib.admin"]
    with override_settings(INSTALLED_APPS=installed, SESSION_ARMOR_STATE_KEY=KEY):
        from django.contrib import admin

        store = DatabaseSessionRegistry()
        for name in ("a", "b", "c"):
            store.add(record(name * 64))
        model_admin = admin.site._registry[SessionEntry]
        request = RequestFactory().post("/")

        with caplog.at_level(logging.INFO, logger="security.audit"):
            model_admin.delete_model(request, SessionEntry.objects.get(session_identifier="a" * 64))
            model_admin.delete_queryset(request, SessionEntry.objects.all())

    assert SessionEntry.objects.count() == 0
    events = [json.loads(item.getMessage().split(" ", 1)[1]) for item in caplog.records]
    assert [event["event"] for event in events] == ["session.ended"] * 3
    assert sorted(event["sid"] for event in events) == ["a" * 16, "b" * 16, "c" * 16]
    assert {event["reason"] for event in events} == {"ended_on_request"}


@pytest.mark.django_db(transaction=True)
def test_a_deletion_in_the_admin_that_is_rolled_back_is_not_audited(caplog) -> None:
    """The admin deletes in a transaction, and a log entry of its own that
    cannot be written takes the deletion back."""

    from django.conf import settings
    from django.db import transaction

    installed = [*settings.INSTALLED_APPS, "django.contrib.messages", "django.contrib.admin"]
    with override_settings(
        INSTALLED_APPS=installed, SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_REGISTRY=DB_REGISTRY
    ):
        from django.contrib import admin

        DatabaseSessionRegistry().add(record("a" * 64))
        model_admin = admin.site._registry[SessionEntry]
        request = RequestFactory().post("/")

        with caplog.at_level(logging.INFO, logger="security.audit"):
            with pytest.raises(RuntimeError), transaction.atomic():
                model_admin.delete_model(request, SessionEntry.objects.get())
                raise RuntimeError("the admin's log could not be written")
            assert caplog.records == [] and SessionEntry.objects.count() == 1
            with transaction.atomic():
                model_admin.delete_queryset(request, SessionEntry.objects.all())
                assert caplog.records == []

    (event,) = [json.loads(item.getMessage().split(" ", 1)[1]) for item in caplog.records]
    assert (event["event"], event["sid"]) == ("session.ended", "a" * 16)


# -- key rotation -------------------------------------------------------------

OLD_KEY = "o" * 32


def test_rotating_the_state_key_keeps_sessions_and_their_records() -> None:
    store = InMemorySessionRegistry()
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_REGISTRY=store, SESSION_ARMOR_STATE_KEY=OLD_KEY):
        session = sign_in(alice)
        (before,) = store.records("alice")

    with override_settings(
        SESSION_ARMOR_REGISTRY=store,
        SESSION_ARMOR_STATE_KEY=KEY,
        SESSION_ARMOR_STATE_KEY_FALLBACKS=[OLD_KEY],
        SESSION_ARMOR_MAX_SESSIONS=1,
        SESSION_ARMOR_SESSION_LIMIT_ACTION="refuse",
    ):
        request, response = visit(alice, session, now=NOW + 120)
        assert response.status_code == 200 and request.session_assurance.trusted
        (after,) = store.records("alice")
        # The session keeps the name it was given.
        assert after.session_identifier == request.session_assurance.session_identifier
        assert after.session_identifier == before.session_identifier
        assert sessions.current_session_identifier(request) == before.session_identifier
        assert after.established_at == before.established_at
        # Still one session against the limit, and it can still be ended.
        assert visit(alice, session, now=NOW + 121)[1].status_code == 200
        assert sessions.end_session(request, after.session_identifier) is True
        assert visit(alice, session, now=NOW + 122)[0].session_assurance.reason == "session_ended"


def test_a_django_secret_key_rotation_keeps_sessions_too() -> None:
    store = InMemorySessionRegistry()
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_REGISTRY=store, SECRET_KEY=OLD_KEY):
        session = sign_in(alice)

    with override_settings(
        SESSION_ARMOR_REGISTRY=store, SECRET_KEY=KEY, SECRET_KEY_FALLBACKS=[OLD_KEY]
    ):
        assert visit(alice, session, now=NOW + 5)[1].status_code == 200
        assert len(store.records("alice")) == 1


def test_logout_after_a_rotation_removes_the_record_under_the_retired_key() -> None:
    store = InMemorySessionRegistry()
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_REGISTRY=store, SESSION_ARMOR_STATE_KEY=OLD_KEY):
        session = sign_in(alice)

    with override_settings(
        SESSION_ARMOR_REGISTRY=store,
        SESSION_ARMOR_STATE_KEY=KEY,
        SESSION_ARMOR_STATE_KEY_FALLBACKS=[OLD_KEY],
    ):
        SessionSecurityMiddleware.forget_on_logout(
            request=request_for(alice, session=session), user=alice
        )

    assert store.records("alice") == ()


# -- rules a registry brings --------------------------------------------------


def test_a_registry_requires_sessions_to_be_bound_at_login() -> None:
    alice = FakeUser()
    with override_settings(
        SESSION_ARMOR_REGISTRY=InMemorySessionRegistry(),
        SESSION_ARMOR_STATE_KEY=KEY,
        SESSION_ARMOR_REQUIRE_ESTABLISH=False,
        MIDDLEWARE=MIDDLEWARE,
    ):
        with pytest.raises(SessionConfigurationError, match="REQUIRE_ESTABLISH = True"):
            visit(alice, FakeSession())
        assert "session_armor.E001" in {item.id for item in checks.check_configuration()}


def test_an_ended_sessions_cookie_is_never_bound_again(registry) -> None:
    alice = FakeUser()
    session = sign_in(alice)
    request, _ = visit(alice, session)
    sessions.end_all_sessions(alice)

    assert visit(alice, session, now=NOW + 2)[0].session_assurance.reason == "session_ended"
    again, response = visit(alice, session, now=NOW + 3)

    assert again.session_assurance.reason == "session_not_established"
    assert response.status_code == 302 and registry.records("alice") == ()
    del request


def test_a_registry_class_as_the_setting_is_refused() -> None:
    alice = FakeUser()
    with override_settings(
        SESSION_ARMOR_REGISTRY=InMemorySessionRegistry, SESSION_ARMOR_STATE_KEY=KEY
    ):
        with pytest.raises(SessionConfigurationError, match="registry object"):
            visit(alice, FakeSession())


def test_a_label_hook_that_fails_leaves_the_session_unbound(registry) -> None:
    class Broken(SessionSecurityMiddleware):
        def get_client_label(self, request) -> str:
            raise RuntimeError("no label")

    alice = FakeUser()
    request = request_for(alice)

    with at(NOW), pytest.raises(RuntimeError, match="no label"):
        Broken(ok).establish(request)

    assert "_sa_nonce" not in request.session and registry.records("alice") == ()


@pytest.mark.django_db
def test_end_all_reaches_more_records_than_the_store_returns_at_once() -> None:
    _registry_from_path.cache_clear()
    SessionEntry.objects.bulk_create(
        SessionEntry(
            subject="alice",
            session_identifier=f"{index:064d}",
            established_at=NOW,
            last_seen_at=NOW + index,
        )
        for index in range(2_500)
    )
    DatabaseSessionRegistry().add(record("b" * 64, subject="bob"))

    with override_settings(SESSION_ARMOR_REGISTRY=DB_REGISTRY, SESSION_ARMOR_STATE_KEY=KEY):
        assert len(DatabaseSessionRegistry().records("alice")) == 2_000
        assert sessions.end_all_sessions(FakeUser()) == 2_500

    assert list(SessionEntry.objects.values_list("subject", flat=True)) == ["bob"]
    _registry_from_path.cache_clear()


@pytest.mark.django_db
def test_a_sign_in_trims_a_subject_with_too_many_records() -> None:
    _registry_from_path.cache_clear()
    SessionEntry.objects.bulk_create(
        SessionEntry(
            subject="alice",
            session_identifier=f"{index:064d}",
            established_at=NOW,
            last_seen_at=NOW,
        )
        for index in range(1_200)
    )

    with override_settings(SESSION_ARMOR_REGISTRY=DB_REGISTRY, SESSION_ARMOR_STATE_KEY=KEY):
        session = sign_in(FakeUser())
        assert visit(FakeUser(), session)[1].status_code == 200

    assert SessionEntry.objects.filter(subject="alice").count() == 1_000
    _registry_from_path.cache_clear()


def test_the_database_registry_needs_its_app() -> None:
    cookies = "django.contrib.sessions.backends.db"

    def ids(installed) -> set[str]:
        with override_settings(
            SESSION_ARMOR_STATE_KEY=KEY,
            SESSION_ENGINE=cookies,
            MIDDLEWARE=MIDDLEWARE,
            SESSION_ARMOR_REGISTRY=DB_REGISTRY,
        ):
            with patch.object(checks.apps, "is_installed", return_value=installed):
                return {message.id for message in checks.check_deployment()}

    assert "session_armor.E006" in ids(False)
    assert "session_armor.E006" not in ids(True)


@pytest.mark.parametrize(
    ("vendor", "options", "reported"),
    [
        ("mysql", {}, False),
        ("mysql", {"isolation_level": "read committed"}, False),
        ("mysql", {"isolation_level": "serializable"}, False),
        ("mysql", {"isolation_level": "Repeatable Read"}, True),
        # The server's own default, which is REPEATABLE READ.
        ("mysql", {"isolation_level": None}, True),
        ("postgresql", {"isolation_level": 3}, False),
        ("sqlite", {}, False),
    ],
)
def test_the_deploy_check_warns_about_transactions_that_read_an_old_snapshot(
    vendor: str, options: dict, reported: bool
) -> None:
    def ids(alias: str, registry: object) -> set[str]:
        connection = SimpleNamespace(vendor=vendor, settings_dict={"OPTIONS": options})
        with (
            override_settings(
                SESSION_ARMOR_STATE_KEY=KEY, MIDDLEWARE=MIDDLEWARE, SESSION_ARMOR_REGISTRY=registry
            ),
            patch("django.db.connections", {alias: connection}),
        ):
            return {message.id for message in checks.check_deployment()}

    assert ("session_armor.W026" in ids("default", DB_REGISTRY)) is reported
    own = DatabaseSessionRegistry(using="sessions")
    assert ("session_armor.W026" in ids("sessions", own)) is reported
    # A database that is not there is for Django to report.
    assert "session_armor.W026" not in ids("elsewhere", own)
    assert "session_armor.W026" not in ids("default", InMemorySessionRegistry())


def test_a_claim_that_follows_the_credential_ends_a_sign_in_that_was_under_way(registry) -> None:
    """The recipe of docs/sessions.md, "When a password or a second factor changes"."""

    class FollowsThePasskey(SessionSecurityMiddleware):
        def get_critical_claims(self, user):
            return [*super().get_critical_claims(user), user.passkey_changed_at]

    def account(passkey_changed_at: str) -> FakeUser:
        user = FakeUser()
        user.passkey_changed_at = passkey_changed_at
        return user

    middleware = FollowsThePasskey(ok)
    kept, late = request_for(account("1")), request_for(account("1"))
    middleware.establish(kept)

    middleware.rebaseline_claims(kept, account("2"))
    assert middleware.credential_changed(kept, account("2"), credential="passkey") == 0
    # This sign-in loaded the account, and checked its old passkey, before the change.
    middleware.establish(late)

    refused, served = (request_for(account("2"), session=r.session) for r in (late, kept))
    assert middleware(refused).status_code == 302
    assert middleware(served).status_code == 200 and served.session_assurance.trusted
    assert len(registry.records("alice")) == 1


def test_a_registry_whose_module_fails_to_load_is_a_configuration_error() -> None:
    _registry_from_path.cache_clear()
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_REGISTRY=DB_REGISTRY, SESSION_ARMOR_STATE_KEY=KEY):
        with patch(
            "session_armor.adapters.django.session.import_string",
            side_effect=RuntimeError("Model class doesn't declare an explicit app_label"),
        ):
            with pytest.raises(SessionConfigurationError, match="INSTALLED_APPS"):
                visit(alice, FakeSession())
    _registry_from_path.cache_clear()


# -- failures and sealed events -----------------------------------------------


class FailingRemoval(InMemorySessionRegistry):
    def remove(self, subject: str, session_identifier: str) -> bool:
        raise OSError("store down")


def test_a_record_that_cannot_be_removed_never_keeps_the_session(caplog) -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_REGISTRY=FailingRemoval(), SESSION_ARMOR_STATE_KEY=KEY):
        session = sign_in(alice)
        with caplog.at_level(logging.WARNING, logger="session_armor.session"):
            _, response = visit(alice, session, ip="203.0.113.9", agent="Other/9")
            SessionSecurityMiddleware.forget_on_logout(
                request=request_for(alice, session=sign_in(alice)), user=alice
            )

    assert response.status_code == 302 and "_sa_nonce" not in session
    assert caplog.text.count("could not remove a session record") == 2
    # A record left behind at sign-out matters to the operator: it is an error.
    levels = [item.levelname for item in caplog.records if item.name == "session_armor.session"]
    assert levels == ["WARNING", "ERROR"]


def test_a_registry_that_cannot_be_read_fails_the_request_closed(caplog) -> None:
    class Unreadable(InMemorySessionRegistry):
        def get(self, subject: str, session_identifier: str):
            raise OSError("store down")

    alice = FakeUser()
    with override_settings(SESSION_ARMOR_REGISTRY=Unreadable(), SESSION_ARMOR_STATE_KEY=KEY):
        session = sign_in(alice)
        with caplog.at_level(logging.WARNING, logger="session_armor.session"):
            request, response = visit(alice, session)

    assert request.session_assurance.reason == "session_evaluation_error"
    assert response.status_code == 302


def test_a_sign_in_that_cannot_be_recorded_binds_nothing() -> None:
    class Unwritable(InMemorySessionRegistry):
        def add(self, record: SessionRecord) -> None:
            raise OSError("store down")

    request = request_for(FakeUser())
    with override_settings(SESSION_ARMOR_REGISTRY=Unwritable(), SESSION_ARMOR_STATE_KEY=KEY):
        with at(NOW), pytest.raises(OSError):
            SessionSecurityMiddleware(ok).establish(request)

    assert "_sa_nonce" not in request.session


def test_a_misconfigured_registry_is_reported_at_logout_and_does_not_block_termination(
    caplog,
) -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_REGISTRY=5):
        with caplog.at_level(logging.WARNING, logger="session_armor.session"):
            # A logout is never failed, whatever is wrong with the settings.
            SessionSecurityMiddleware.forget_on_logout(
                request=request_for(alice, session=FakeSession()), user=alice
            )
            request = request_for(alice, session=FakeSession())
            response = SessionSecurityMiddleware(ok)._terminate(request, "absolute_timeout")

    assert response.status_code == 302
    assert caplog.text.count("could not remove a session record") == 2


def test_ended_session_events_are_sealed_and_survive_a_broken_audit_logger(
    registry, caplog
) -> None:
    from session_armor import verify_audit_log

    alice = FakeUser()
    sign_in(alice)
    with override_settings(SESSION_ARMOR_AUDIT_SIGNING_KEY="a" * 32):
        with caplog.at_level(logging.INFO, logger="security.audit"), at(NOW + 1):
            assert sessions.end_all_sessions(alice) == 1
        lines = [item.getMessage() for item in caplog.records if item.name == "security.audit"]
        assert verify_audit_log(lines, "a" * 32).ok

        # A level that drops the line uses no event number and raises nothing.
        sign_in(alice, now=NOW + 2)
        logging.getLogger("security.audit").setLevel(logging.ERROR)
        try:
            with at(NOW + 3):
                assert sessions.end_all_sessions(alice) == 1
        finally:
            logging.getLogger("security.audit").setLevel(logging.NOTSET)

    with patch("session_armor.adapters.django.session.json.dumps", side_effect=ValueError):
        sign_in(alice, now=NOW + 4)
        with caplog.at_level(logging.CRITICAL, logger="security.audit"), at(NOW + 5):
            assert sessions.end_all_sessions(alice) == 1
    assert "Security audit failed while recording an ended session" in caplog.text


# -- found in a third review: the limit when a sign-in's transaction commits ---------------------


def _audited(caplog) -> list[dict]:
    return [
        json.loads(entry.getMessage().split(" ", 1)[1])
        for entry in caplog.records
        if entry.name == "security.audit"
    ]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(("action", "kept"), [("refuse", "other"), ("evict_oldest", "mine")])
def test_the_limit_is_applied_again_when_the_sign_ins_transaction_commits(
    caplog, action: str, kept: str
) -> None:
    from django.db import transaction

    _registry_from_path.cache_clear()
    alice = FakeUser()
    with override_settings(
        SESSION_ARMOR_REGISTRY=DB_REGISTRY,
        SESSION_ARMOR_STATE_KEY=KEY,
        SESSION_ARMOR_MAX_SESSIONS=1,
        SESSION_ARMOR_SESSION_LIMIT_ACTION=action,
    ):
        with caplog.at_level(logging.INFO, logger="security.audit"):
            with transaction.atomic():  # as ATOMIC_REQUESTS wraps the view
                session = sign_in(alice, now=NOW + 5)
                mine = SessionEntry.objects.get().session_identifier
                # Another sign-in's record, which this transaction could not
                # see when it counted and which has committed by now.
                DatabaseSessionRegistry().add(record("other"))
                assert SessionEntry.objects.count() == 2
                assert [entry["event"] for entry in _audited(caplog)] == ["session.established"]

            # Committed: the limit holds, and the session that went is audited.
            (left,) = SessionEntry.objects.all()
        # refuse keeps the one established first, evict_oldest the one seen last.
        gone = "other" if kept == "mine" else mine
        assert left.session_identifier == (mine if kept == "mine" else "other")
        (event,) = [entry for entry in _audited(caplog) if entry["event"] == "session.ended"]
        assert (event["reason"], event["sid"]) == ("session_limit", gone[:16])
        status = visit(alice, session, now=NOW + 6)[0].session_assurance.reason
        assert status == ("session_ended" if kept == "other" else "validated")
    _registry_from_path.cache_clear()


@pytest.mark.django_db(transaction=True)
def test_a_sign_in_that_is_rolled_back_settles_nothing_and_leaves_no_record() -> None:
    from django.db import transaction

    store = DatabaseSessionRegistry()
    called: list[int] = []
    # Outside a transaction there is nothing to wait for.
    assert store.after_commit(lambda: called.append(1)) is False

    with pytest.raises(RuntimeError), transaction.atomic():
        assert store.after_commit(lambda: called.append(2)) is True
        store.add(record("s1"))
        raise RuntimeError("the view failed")

    assert called == [] and SessionEntry.objects.count() == 0
    with transaction.atomic(using="default"):
        assert DatabaseSessionRegistry(using="default").after_commit(lambda: called.append(3))
    assert called == [3]
