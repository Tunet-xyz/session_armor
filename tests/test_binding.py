"""Binding tolerance: a User-Agent that survives updates, naming the factor
that changed, and observing a binding change without ending the session."""

from __future__ import annotations

import json
import logging
from unittest.mock import patch

import pytest
from django.contrib.sessions.backends.db import SessionStore
from django.http import HttpResponse
from django.test import RequestFactory

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    StepUpRequirement,
    binding,
)
from session_armor.adapters.django import SessionSecurityMiddleware

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("user-123", ("user-123", "alice@example.com"))
CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36"
)
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"
HOME = ClientContext(remote_addr="10.0.0.1", user_agent=CHROME.format(124))
UPDATED = ClientContext(remote_addr="10.0.0.1", user_agent=CHROME.format(125))
OTHER_BROWSER = ClientContext(remote_addr="10.0.0.1", user_agent=FIREFOX)
MOVED = ClientContext(remote_addr="203.0.113.9", user_agent=CHROME.format(124))
BOTH = ClientContext(remote_addr="203.0.113.9", user_agent=FIREFOX)


def guard(**options: object) -> SessionGuard:
    return SessionGuard(SessionArmorConfig(state_key=KEY, **options))  # type: ignore[arg-type]


def signed_in(engine: SessionGuard, client: ClientContext = HOME) -> dict[str, object]:
    session: dict[str, object] = {}
    engine.establish(session, ALICE, client, now=NOW)
    return session


def events(caplog, logger: str = "security.audit"):
    found = []
    for record in caplog.records:
        if record.name == logger:
            prefix, _, entry = record.getMessage().partition(" ")
            found.append((record.levelno, prefix, json.loads(entry)))
    return found


# --- the stable form of a User-Agent ----------------------------------------------------------


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (CHROME.format(124), CHROME.format(131)),
        (FIREFOX, FIREFOX.replace("125.0", "126.0")),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/18.0.1 Safari/605.1.15",
        ),
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0_1 like Mac OS X) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
        ),
    ],
)
def test_an_update_does_not_change_the_stable_form(before: str, after: str) -> None:
    assert before != after
    assert binding.stable_user_agent(before) == binding.stable_user_agent(after)


def test_the_stable_form_keeps_the_browser_and_the_platform() -> None:
    chrome = binding.stable_user_agent(CHROME.format(124))

    assert chrome == (
        "Mozilla/0 (Windows NT 0; Win0; x0) AppleWebKit/0 (KHTML, like Gecko) Chrome/0 Safari/0"
    )
    edge = binding.stable_user_agent(CHROME.format(124) + " Edg/124.0.0.0")
    mac = binding.stable_user_agent(CHROME.format(124).replace("Windows NT 10.0", "Macintosh"))
    assert len({chrome, edge, mac, binding.stable_user_agent(FIREFOX)}) == 4
    assert binding.stable_user_agent("") == "" and binding.stable_user_agent("curl") == "curl"


# --- the engine: stable binding ---------------------------------------------------------------


def test_exact_binding_ends_a_session_at_a_browser_update_and_stable_binding_keeps_it() -> None:
    exact, stable = guard(), guard(user_agent_binding="stable")

    assert exact.evaluate(signed_in(exact), ALICE, UPDATED, now=NOW + 1).violation == (
        "fingerprint_mismatch"
    )
    session = signed_in(stable)
    verdict = stable.evaluate(session, ALICE, UPDATED, now=NOW + 1)
    assert verdict.ok and verdict.assurance.binding_factors == ("ip", "user_agent")
    assert not verdict.binding_changed


def test_stable_binding_still_ends_a_session_from_another_browser_or_address() -> None:
    stable = guard(user_agent_binding="stable")

    for client in (OTHER_BROWSER, MOVED):
        assert stable.evaluate(signed_in(stable), ALICE, client, now=NOW + 1).violation == (
            "fingerprint_mismatch"
        )


def test_sessions_bound_exactly_survive_the_switch_to_stable_and_are_rebound() -> None:
    session = signed_in(guard())
    before = session["_sa_binding_mac"]
    stable = guard(user_agent_binding="stable")

    assert stable.evaluate(session, ALICE, HOME, now=NOW + 1).ok
    assert session["_sa_binding_mac"] != before
    # Re-bound in the stable form: the next browser update is tolerated.
    assert stable.evaluate(session, ALICE, UPDATED, now=NOW + 2).ok
    # The exact binding it had was the stricter one: an updated browser on the
    # very first request after the switch is still a mismatch.
    assert stable.evaluate(signed_in(guard()), ALICE, UPDATED, now=NOW + 1).violation == (
        "fingerprint_mismatch"
    )


@pytest.mark.parametrize(
    "earlier",
    [
        {},
        {"bind_ipv4_prefix": 24},
        {"user_agent_binding": "stable"},
    ],
)
def test_any_stricter_earlier_binding_is_accepted_when_both_settings_are_relaxed(
    earlier: dict[str, object],
) -> None:
    session = signed_in(guard(**earlier))
    relaxed = guard(bind_ipv4_prefix=24, user_agent_binding="stable")
    neighbour = ClientContext(remote_addr="10.0.0.77", user_agent=CHROME.format(130))

    assert relaxed.evaluate(session, ALICE, HOME, now=NOW + 1).ok
    assert relaxed.evaluate(session, ALICE, neighbour, now=NOW + 2).ok
    assert relaxed.evaluate(session, ALICE, MOVED, now=NOW + 3).violation == "fingerprint_mismatch"


def test_a_user_agent_supplied_as_a_custom_factor_is_bound_in_the_configured_form() -> None:
    stable = guard(user_agent_binding="stable", bind_user_agent=False)
    session: dict[str, object] = {}
    first = ClientContext(remote_addr="10.0.0.1", factors={"user_agent": CHROME.format(1)})
    later = ClientContext(remote_addr="10.0.0.1", factors={"user_agent": CHROME.format(2)})
    stable.establish(session, ALICE, first, now=NOW)

    assert stable.evaluate(session, ALICE, later, now=NOW + 1).ok


@pytest.mark.parametrize(
    "options",
    [
        {"user_agent_binding": "family"},
        {"user_agent_binding": True},
        {"user_agent_binding": None},
        {"binding_enforcement": "off"},
        {"binding_enforcement": False},
        {"binding_enforcement": ["observe"]},
    ],
)
def test_unknown_binding_choices_are_refused(options: dict[str, object]) -> None:
    with pytest.raises(SessionConfigurationError, match="must be"):
        guard(**options)


# --- naming the factor that changed ------------------------------------------------------------


@pytest.mark.parametrize(
    ("client", "factors"),
    [(MOVED, ["ip"]), (UPDATED, ["user_agent"]), (BOTH, ["ip", "user_agent"])],
)
def test_a_termination_names_the_factors_that_changed(client, factors, caplog) -> None:
    engine = guard()
    session = signed_in(engine)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        verdict = engine.evaluate(session, ALICE, client, now=NOW + 1)

    assert verdict.violation == "fingerprint_mismatch"
    ((level, prefix, entry),) = events(caplog)
    assert (level, prefix, entry["factors"]) == (logging.WARNING, "AUDIT_DENIED", factors)
    assert "203.0.113.9" not in caplog.text and "Firefox" not in caplog.text


def test_a_custom_factor_that_appears_disappears_or_changes_is_named(caplog) -> None:
    engine = guard()
    with_device = ClientContext("10.0.0.1", user_agent="A/1", factors={"device": "d-1"})
    other_device = ClientContext("10.0.0.1", user_agent="A/1", factors={"device": "d-2"})
    without = ClientContext("10.0.0.1", user_agent="A/1")

    for first, then, named in (
        (with_device, other_device, ["device"]),
        (without, with_device, ["device"]),
        # The session stores no names, so a factor that is gone cannot be named.
        (with_device, without, ["(missing)"]),
    ):
        caplog.clear()
        session = signed_in(engine, first)
        with caplog.at_level(logging.INFO, logger="security.audit"):
            engine.evaluate(session, ALICE, then, now=NOW + 1)
        assert events(caplog)[0][2]["factors"] == named


@pytest.mark.parametrize(
    "spoil",
    [
        lambda session: session.pop("_sa_factors"),  # bound before digests were stored
        lambda session: session.update(_sa_factors="ip"),
        lambda session: session.update(_sa_factors={}),
        lambda session: session.update(_sa_factors={"ip": 5}),
        lambda session: session.update(_sa_factors={1: "x"}),
        lambda session: session.update(_sa_factors={f"{i:016x}": "0" * 16 for i in range(33)}),
        lambda session: session.update(_sa_factors={"ip": "0" * 16}),  # a name, not a digest
        lambda session: session.update(_sa_factors={"0" * 16: "é" * 16}),
        lambda session: session.update(_sa_factors={"é" * 16: "0" * 16}),
        lambda session: session.update(_sa_factors={"0" * 16: "0" * 15}),
        lambda session: session.update(_sa_factors={"0" * 16: "A" * 16}),
    ],
)
def test_without_usable_digests_nothing_changes_but_the_name_in_the_event(spoil, caplog) -> None:
    engine = guard()
    session = signed_in(engine)
    spoil(session)

    # The digests decide nothing: the session is valid without them ...
    assert engine.evaluate(dict(session), ALICE, HOME, now=NOW + 1).ok
    with caplog.at_level(logging.INFO, logger="security.audit"):
        verdict = engine.evaluate(dict(session), ALICE, MOVED, now=NOW + 1)

    # ... a mismatch ends it for the same reason whatever they say ...
    assert verdict.violation == "fingerprint_mismatch"
    assert "factors" not in events(caplog)[0][2]
    # ... and while observing it is kept and reported, without a name.
    caplog.clear()
    observing = guard(binding_enforcement="observe")
    with caplog.at_level(logging.INFO, logger="security.audit"):
        observed = observing.evaluate(session, ALICE, MOVED, now=NOW + 1)
    assert observed.ok and observed.binding_changed and observed.changed_factors == ()
    assert "factors" not in events(caplog)[0][2]


def test_well_formed_digests_of_other_factors_only_change_the_names() -> None:
    engine = guard()
    session = signed_in(engine)
    session["_sa_factors"] = {"0" * 16: "1" * 16}

    assert engine.evaluate(dict(session), ALICE, HOME, now=NOW + 1).ok
    observed = guard(binding_enforcement="observe").evaluate(session, ALICE, MOVED, now=NOW + 1)
    assert observed.ok and observed.changed_factors == ("(missing)", "ip", "user_agent")


@pytest.mark.parametrize(
    ("earlier", "relaxed", "client", "factors"),
    [
        ({}, {"user_agent_binding": "stable"}, MOVED, ["ip"]),
        ({}, {"bind_ipv4_prefix": 24}, UPDATED, ["user_agent"]),
        (
            {},
            {"bind_ipv4_prefix": 24, "user_agent_binding": "stable"},
            ClientContext("10.0.0.1", user_agent=CHROME.format(124), factors={"device": "d-2"}),
            ["device"],
        ),
        ({"user_agent_binding": "stable"}, {"user_agent_binding": "stable"}, MOVED, ["ip"]),
    ],
)
def test_a_factor_that_matches_in_the_form_it_was_bound_in_is_not_named(
    earlier, relaxed, client, factors, caplog
) -> None:
    first = HOME
    if "device" in factors:
        first = ClientContext("10.0.0.1", user_agent=CHROME.format(124), factors={"device": "d-1"})
    session = signed_in(guard(**earlier), first)

    # The first request after the setting was relaxed is the mismatch.
    with caplog.at_level(logging.INFO, logger="security.audit"):
        verdict = guard(**relaxed).evaluate(session, ALICE, client, now=NOW + 1)

    assert verdict.violation == "fingerprint_mismatch"
    assert events(caplog)[0][2]["factors"] == factors


def test_digests_cannot_keep_a_session_whose_binding_does_not_match() -> None:
    engine = guard()
    session = signed_in(engine)
    thief = signed_in(engine, MOVED)
    # Digests that match the thief's client, on the victim's session.
    session["_sa_factors"] = thief["_sa_factors"]

    assert engine.evaluate(session, ALICE, MOVED, now=NOW + 1).violation == "fingerprint_mismatch"


def test_the_digests_are_short_keyed_per_session_and_follow_a_key_rotation(caplog) -> None:
    engine = guard()
    first, second = signed_in(engine), signed_in(engine)

    stored: dict[str, str] = first["_sa_factors"]  # type: ignore[assignment]
    assert len(stored) == 2
    assert all(len(text) == 16 for pair in stored.items() for text in pair)
    # Neither a value nor a factor's name can be read from the session.
    assert "10.0.0.1" not in json.dumps(first) and "user_agent" not in json.dumps(first)
    assert '"ip"' not in json.dumps(first)
    assert not set(stored) & set(second["_sa_factors"])  # type: ignore[call-overload]
    assert not set(stored.values()) & set(second["_sa_factors"].values())  # type: ignore[attr-defined]

    rotated = SessionGuard(SessionArmorConfig(state_key="n" * 32, state_key_fallbacks=(KEY,)))
    with caplog.at_level(logging.INFO, logger="security.audit"):
        rotated.evaluate(dict(first), ALICE, MOVED, now=NOW + 1)
    # Digests made with the retired key still tell which factor changed.
    assert events(caplog)[0][2]["factors"] == ["ip"]
    kept = dict(first)
    assert rotated.evaluate(kept, ALICE, HOME, now=NOW + 1).ok
    assert kept["_sa_factors"] != first["_sa_factors"]
    alone = SessionGuard(SessionArmorConfig(state_key="n" * 32))
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="security.audit"):
        alone.evaluate(kept, ALICE, UPDATED, now=NOW + 2)
    assert events(caplog)[0][2]["factors"] == ["user_agent"]


def test_a_session_from_an_earlier_release_gains_no_keys_until_it_is_rebound() -> None:
    engine = guard()
    session = signed_in(engine)
    del session["_sa_factors"]

    assert engine.evaluate(session, ALICE, HOME, now=NOW + 1).ok
    assert "_sa_factors" not in session


def test_a_diagnosis_that_fails_never_reaches_the_decision(monkeypatch, caplog) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("diagnosis bug")

    def raising_mac(purpose: str, values: object) -> str:
        raise RuntimeError("mac bug")

    # The helper itself answers "cannot be told" ...
    assert binding.changed_factors({"0" * 16: "0" * 16}, "n", [[("ip", "x")]], [raising_mac]) is None
    assert binding.changed_factors({"0" * 16: "0" * 16}, "n", [], []) is None
    # ... and so does the engine when the helper raises.
    monkeypatch.setattr(binding, "changed_factors", broken)
    engine = guard()
    with caplog.at_level(logging.INFO, logger="security.audit"):
        verdict = engine.evaluate(signed_in(engine), ALICE, MOVED, now=NOW + 1)

    assert verdict.violation == "fingerprint_mismatch"
    assert "factors" not in events(caplog)[0][2]
    observing = guard(binding_enforcement="observe")
    assert observing.evaluate(signed_in(observing), ALICE, MOVED, now=NOW + 1).binding_changed


# --- observing instead of enforcing -----------------------------------------------------------


def test_observe_keeps_the_session_reports_the_change_once_and_rebinds(caplog) -> None:
    engine = guard(binding_enforcement="observe")
    session = signed_in(engine)
    identifier = engine.session_identifier(session, ALICE)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        changed = engine.evaluate(session, ALICE, MOVED, now=NOW + 1)
        again = engine.evaluate(session, ALICE, MOVED, now=NOW + 2)
        back = engine.evaluate(session, ALICE, HOME, now=NOW + 3)

    assert changed.ok and changed.binding_changed and changed.changed_factors == ("ip",)
    assert again.ok and not again.binding_changed and again.changed_factors == ()
    # The original client is now the one that differs: an alternation shows.
    assert back.ok and back.binding_changed
    assert events(caplog) == [
        (
            logging.WARNING,
            "AUDIT",
            {
                "event": "session.binding_changed",
                "uid": "user-123",
                "sid": identifier[:16],  # type: ignore[index]
                "ip_hash": engine.hash_ip(address, length=32),
                "factors": ["ip"],
            },
        )
        for address in ("203.0.113.9", "10.0.0.1")
    ]
    assert engine.session_identifier(session, ALICE) == identifier
    assert changed.assurance.established_at == NOW


def test_observed_binding_vouches_for_nothing() -> None:
    engine = guard(binding_enforcement="observe")
    session = signed_in(engine)

    for client in (HOME, MOVED):
        assurance = engine.evaluate(session, ALICE, client, now=NOW + 1).assurance
        assert assurance.trusted and assurance.binding_factors == ()
        assert StepUpRequirement(binding_factors=frozenset({"ip"})).check(assurance).reason == (
            "binding_factor_required"
        )


def test_observe_changes_nothing_else_that_ends_a_session(caplog) -> None:
    engine = guard(binding_enforcement="observe", idle_timeout=60, absolute_timeout=600)
    renamed = SessionIdentity("user-123", ("user-123", "mallory@example.com"))
    tampered = signed_in(engine)
    tampered["_sa_started_at"] = NOW - 5

    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert engine.evaluate(signed_in(engine), ALICE, MOVED, now=NOW + 61).violation == (
            "idle_timeout"
        )
        assert engine.evaluate(signed_in(engine), renamed, MOVED, now=NOW + 1).violation == (
            "claim_drift"
        )
        assert engine.evaluate(tampered, ALICE, MOVED, now=NOW + 1).violation == (
            "state_integrity_failure"
        )
    # A session that ends is reported as ended, not as an observed change.
    seen = [entry for _, _, entry in events(caplog) if entry["event"] != "session.established"]
    assert [entry["event"] for entry in seen] == ["session.terminated"] * 3
    assert all("factors" not in entry for entry in seen)


def test_observe_does_not_report_a_change_for_a_session_the_registry_ended(caplog) -> None:
    from session_armor import InMemorySessionRegistry

    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True, binding_enforcement="observe"),
        registry=InMemorySessionRegistry(),
    )
    session = signed_in(engine)
    engine.end_all_sessions("user-123")
    caplog.clear()

    with caplog.at_level(logging.INFO, logger="security.audit"):
        verdict = engine.evaluate(session, ALICE, MOVED, now=NOW + 1)

    assert verdict.violation == "session_ended" and not verdict.binding_changed
    assert [entry["event"] for _, _, entry in events(caplog)] == ["session.terminated"]


def test_an_engine_says_in_its_log_that_it_only_observes(caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="session_armor.session"):
        guard()
        assert caplog.records == []
        guard(binding_enforcement="observe")

    assert ['"observe"' in record.getMessage() for record in caplog.records] == [True]


def test_a_value_too_long_to_bind_is_refused_in_either_form() -> None:
    huge = ClientContext(remote_addr="10.0.0.1", user_agent="1." * 40_000)

    assert binding.stable_user_agent(huge.user_agent) == huge.user_agent
    assert binding.stable_user_agent("é1" * 9_000) == "é1" * 9_000  # over the limit in bytes
    for engine in (guard(), guard(user_agent_binding="stable")):
        with pytest.raises(ValueError, match="maximum encoded length"):
            engine.establish({}, ALICE, huge, now=NOW)


def test_only_ascii_digits_are_version_numbers() -> None:
    assert binding.stable_user_agent("App/１２３ ١٢٣.٤ 12.3") == "App/１２３ ١٢٣.٤ 0"


def test_recording_an_authentication_does_not_rebind_an_observed_session() -> None:
    engine = guard(binding_enforcement="observe")
    session = signed_in(engine)
    bound = session["_sa_binding_mac"]

    engine.record_authentication(session, ALICE, MOVED, ["otp"], now=NOW + 1)

    assert session["_sa_binding_mac"] == bound
    # The next request still reports the change.
    assert engine.evaluate(session, ALICE, MOVED, now=NOW + 2).binding_changed


def test_an_observed_change_is_sealed_when_a_signing_key_is_set(caplog) -> None:
    from session_armor import verify_audit_log

    engine = guard(binding_enforcement="observe", audit_signing_key=b"s" * 32)
    session = signed_in(engine)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine.evaluate(session, ALICE, MOVED, now=NOW + 1)
    lines = [record.getMessage() for record in caplog.records if record.name == "security.audit"]

    assert verify_audit_log(lines, b"s" * 32, chains_start_at_one=True).ok
    assert not verify_audit_log([lines[0].replace('"ip"', '"user_agent"')], b"s" * 32).ok


# --- Django -----------------------------------------------------------------------------------


class User:
    is_authenticated = True
    sub = "user-123"
    email = "test@example.com"


def ok_response(_request):
    return HttpResponse("OK")


def django_request(session, *, address="10.0.0.1", user_agent=CHROME.format(124)):
    request = RequestFactory().get("/")
    request.user = User()
    request.session = session
    request.META["REMOTE_ADDR"] = address
    request.META["HTTP_USER_AGENT"] = user_agent
    return request


def at(moment: float):
    return patch("session_armor.adapters.django.session.time.time", return_value=moment)


def django_sign_in(middleware) -> str:
    login = django_request(SessionStore())
    with at(NOW):
        middleware.establish(login)
    login.session.save()
    return login.session.session_key


def served(middleware, key, moment, **client):
    request = django_request(SessionStore(session_key=key), **client)
    with at(moment):
        response = middleware(request)
    request.session.save()
    return request, response


@pytest.mark.django_db
def test_django_stable_binding_keeps_a_session_across_a_browser_update(settings) -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    exact = django_sign_in(middleware)
    assert served(middleware, exact, NOW + 1, user_agent=CHROME.format(125))[1].status_code == 302

    kept = django_sign_in(middleware)  # bound exactly, before the setting changes
    settings.SESSION_ARMOR_USER_AGENT_BINDING = "stable"
    assert served(middleware, kept, NOW + 1)[1].status_code == 200
    request, response = served(middleware, kept, NOW + 2, user_agent=CHROME.format(125))
    assert response.status_code == 200
    assert request.session_assurance.binding_factors == ("ip", "user_agent")
    assert served(middleware, kept, NOW + 3, user_agent=FIREFOX)[1].status_code == 302


@pytest.mark.django_db
def test_django_and_the_engine_accept_each_others_binding(settings) -> None:
    settings.SESSION_ARMOR_STATE_KEY = KEY
    settings.SESSION_ARMOR_USER_AGENT_BINDING = "stable"
    middleware = SessionSecurityMiddleware(ok_response)
    engine = guard(user_agent_binding="stable")
    key = django_sign_in(middleware)
    state = dict(SessionStore(session_key=key).items())

    verdict = engine.evaluate(state, ALICE_DJANGO, UPDATED, now=NOW + 1)
    assert verdict.ok
    # The digests are the same too: either side names the factor that changed.
    assert state["_sa_factors"] == SessionStore(session_key=key)["_sa_factors"]

    from_engine: dict[str, object] = {}
    engine.establish(from_engine, ALICE_DJANGO, HOME, now=NOW)
    store = SessionStore()
    store.update(from_engine)
    store.save()
    request, response = served(middleware, store.session_key, NOW + 1, address="203.0.113.9")
    assert response.status_code == 302
    assert request.session_assurance.reason == "fingerprint_mismatch"


ALICE_DJANGO = SessionIdentity("user-123", ("user-123", "test@example.com"))


@pytest.mark.django_db
def test_django_names_the_changed_factor_in_the_termination(caplog) -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        served(middleware, key, NOW + 1, address="203.0.113.9")

    assert events(caplog)[0][2]["factors"] == ["ip"]
    assert events(caplog)[0][2]["reason"] == "fingerprint_mismatch"


@pytest.mark.django_db
def test_django_names_only_what_changed_after_both_settings_were_relaxed(
    settings, caplog, monkeypatch
) -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    exact = django_sign_in(middleware)
    other = django_sign_in(middleware)
    broken = django_sign_in(middleware)
    settings.SESSION_ARMOR_USER_AGENT_BINDING = "stable"
    settings.SESSION_ARMOR_BIND_IPV4_PREFIX = 24

    # Bound exactly, still accepted from the same client and re-bound ...
    assert served(middleware, exact, NOW + 1)[1].status_code == 200
    assert served(middleware, exact, NOW + 2, address="10.0.0.9", user_agent=CHROME.format(130))[
        1
    ].status_code == 200
    # ... and a first request from another network names the address alone.
    with caplog.at_level(logging.INFO, logger="security.audit"):
        served(middleware, other, NOW + 1, address="203.0.113.9")
    assert events(caplog)[0][2]["factors"] == ["ip"]

    # A diagnosis that fails changes nothing but the event.
    caplog.clear()
    monkeypatch.setattr(
        binding, "changed_factors", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError())
    )
    with caplog.at_level(logging.INFO, logger="security.audit"):
        request, response = served(middleware, broken, NOW + 1, address="203.0.113.9")
    assert response.status_code == 302
    assert request.session_assurance.reason == "fingerprint_mismatch"
    assert "factors" not in events(caplog)[0][2]


@pytest.mark.django_db
def test_django_observes_a_binding_change_and_calls_the_hook(settings, caplog) -> None:
    seen: list[tuple[str, tuple[str, ...]]] = []

    class Observing(SessionSecurityMiddleware):
        def on_binding_change(self, request, factors):
            seen.append((request.user.sub, tuple(factors)))
            raise RuntimeError("a failing hook never stops the request")

    settings.SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"
    middleware = Observing(ok_response)
    key = django_sign_in(middleware)

    with caplog.at_level(logging.WARNING, logger="security.audit"):
        request, response = served(middleware, key, NOW + 1, address="203.0.113.9")
        _, again = served(middleware, key, NOW + 2, address="203.0.113.9")

    assert response.status_code == again.status_code == 200
    assert request.session_assurance.trusted
    assert request.session_assurance.binding_factors == ()
    assert seen == [("user-123", ("ip",))]
    ((level, prefix, entry),) = events(caplog)
    assert (level, prefix) == (logging.WARNING, "AUDIT")
    assert entry == {
        "event": "session.binding_changed",
        "uid": "user-123",
        "sid": request.session_assurance.session_identifier[:16],
        "ip_hash": entry["ip_hash"],
        "factors": ["ip"],
    }
    assert "203.0.113.9" not in caplog.text


@pytest.mark.django_db
def test_django_refresh_assurance_writes_nothing_for_an_observed_change(settings) -> None:
    settings.SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"
    middleware = SessionSecurityMiddleware(ok_response)
    request, _ = served(middleware, django_sign_in(middleware), NOW + 1)
    bound = request.session["_sa_binding_mac"]
    request.META["REMOTE_ADDR"] = "203.0.113.9"

    with at(NOW + 2):
        refreshed = middleware.refresh_assurance(request)

    assert refreshed is not None and refreshed.trusted
    assert request.session["_sa_binding_mac"] == bound


@pytest.mark.django_db
def test_django_observed_change_is_sealed(settings, caplog) -> None:
    from session_armor import verify_audit_log
    from session_armor.adapters.django import utils as armor_utils

    settings.SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"
    settings.SESSION_ARMOR_AUDIT_SIGNING_KEY = b"s" * 32
    armor_utils._sealer_for.cache_clear()
    try:
        middleware = SessionSecurityMiddleware(ok_response)
        key = django_sign_in(middleware)
        # Dropped by the logger's level: it must not use an event number.
        with caplog.at_level(logging.ERROR, logger="security.audit"):
            served(middleware, key, NOW + 1, address="203.0.113.9")
        with caplog.at_level(logging.WARNING, logger="security.audit"):
            served(middleware, key, NOW + 2, address="198.51.100.4")
        lines = [r.getMessage() for r in caplog.records if r.name == "security.audit"]

        assert len(lines) == 1 and events(caplog)[0][2]["seq"] == 1
        assert verify_audit_log(lines, b"s" * 32, chains_start_at_one=True).ok
    finally:
        armor_utils._sealer_for.cache_clear()


@pytest.mark.django_db
def test_django_a_failing_audit_log_does_not_stop_an_observed_request(settings, caplog) -> None:
    settings.SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware)

    with (
        caplog.at_level(logging.WARNING, logger="security.audit"),
        patch("session_armor.adapters.django.session.hash_ip", side_effect=ValueError("x")),
    ):
        _, response = served(middleware, key, NOW + 1, address="203.0.113.9")

    assert response.status_code == 200
    assert [record.levelno for record in caplog.records] == [logging.CRITICAL]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SESSION_ARMOR_USER_AGENT_BINDING", "family"),
        ("SESSION_ARMOR_USER_AGENT_BINDING", True),
        ("SESSION_ARMOR_BINDING_ENFORCEMENT", "off"),
        ("SESSION_ARMOR_BINDING_ENFORCEMENT", None),
    ],
)
def test_django_refuses_an_unknown_choice_on_a_request(
    settings, name: str, value: object
) -> None:
    setattr(settings, name, value)

    with pytest.raises(SessionConfigurationError, match=name):
        SessionSecurityMiddleware(ok_response)(django_request({}))
