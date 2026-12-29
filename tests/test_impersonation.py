"""Impersonation in the engine: a user's session that names who is really using it."""

from __future__ import annotations

import json
import logging

import pytest

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor import impersonation as grants
from session_armor.assurance import AssuranceStatus, SessionAssurance
from session_armor.registry import InMemorySessionRegistry

KEY = "k" * 32
NOW = 1_000_000.0
STAFF = SessionIdentity("staff-7", claims=("support",))
ALICE = SessionIdentity("alice", claims=("customer",))
BOB = SessionIdentity("bob")
DESK = ClientContext(remote_addr="10.0.0.9", user_agent="Desk/1.0")
ELSEWHERE = ClientContext(remote_addr="10.0.0.66", user_agent="Other/1.0")


def guard(*, registry: bool = False, **config) -> SessionGuard:
    settings = SessionArmorConfig(state_key=KEY, require_establish=True, **config)
    return SessionGuard(settings, registry=InMemorySessionRegistry() if registry else None)


def staff_session(engine: SessionGuard, *, now: float = NOW, methods=("otp", "pwd")) -> dict:
    session: dict = {}
    engine.establish(session, STAFF, DESK, now=now, authentication_methods=methods)
    return session


def impersonating(engine: SessionGuard, **options) -> dict:
    session = staff_session(engine)
    engine.impersonate(session, STAFF, ALICE, DESK, reason="ticket 4711", now=NOW + 10, **options)
    return session


def link_subject(engine: SessionGuard, target: str = "alice") -> str:
    """The subject impersonations of ``target`` keep their links under."""

    return engine._book.link_subject(target)


def audit(caplog) -> list[dict]:
    return [
        json.loads(record.getMessage().split(" ", 1)[1])
        for record in caplog.records
        if record.name == "security.audit"
    ]


# --- what an impersonated session is ----------------------------------------------------------


def test_the_session_is_the_users_and_names_the_actor() -> None:
    engine = guard()
    session = impersonating(engine)

    verdict = engine.evaluate(session, ALICE, DESK, now=NOW + 20)

    assert verdict.ok
    evidence = verdict.assurance
    assert evidence.subject_identifier == "alice"
    assert evidence.impersonator == "staff-7" and evidence.impersonated
    assert evidence.impersonation_expires_at == NOW + 10 + 900
    assert evidence.established_at == NOW + 10
    context = evidence.to_authorization_context()
    assert context["impersonator"] == "staff-7"
    assert context["impersonation_expires_at"] == NOW + 910


def test_it_carries_nothing_the_actor_proved_and_records_nothing_new() -> None:
    engine = guard()
    session = impersonating(engine)

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).assurance.authentication == ()
    with pytest.raises(PermissionError, match="records no authentication"):
        engine.record_authentication(session, ALICE, DESK, ["otp"], now=NOW + 30)
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 40).assurance.authentication == ()


def test_it_is_no_longer_the_actors_session() -> None:
    engine = guard()
    session = impersonating(engine)

    assert engine.evaluate(session, STAFF, DESK, now=NOW + 20).violation == (
        "state_integrity_failure"
    )


def test_an_ordinary_session_names_no_impersonator() -> None:
    engine = guard()
    session = staff_session(engine)

    evidence = engine.evaluate(session, STAFF, DESK, now=NOW + 1).assurance

    assert evidence.impersonator is None and not evidence.impersonated
    assert evidence.to_authorization_context()["impersonator"] is None


def test_it_is_bound_to_the_actors_client() -> None:
    engine = guard()
    session = impersonating(engine)

    assert engine.evaluate(session, ALICE, ELSEWHERE, now=NOW + 20).violation == (
        "fingerprint_mismatch"
    )


# --- its end ----------------------------------------------------------------------------------


def test_it_expires_and_the_termination_names_the_actor(caplog) -> None:
    engine = guard()
    session = impersonating(engine)

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 909).ok
    with caplog.at_level(logging.INFO, logger="security.audit"):
        verdict = engine.evaluate(session, ALICE, DESK, now=NOW + 910)

    assert verdict.violation == "impersonation_expired" and session == {}
    (event,) = audit(caplog)
    assert (event["event"], event["reason"], event["uid"], event["actor"]) == (
        "session.terminated",
        "impersonation_expired",
        "alice",
        "staff-7",
    )


def test_a_lifetime_can_shorten_the_configured_one_and_never_lengthen_it() -> None:
    engine = guard(impersonation_lifetime=600)
    session = impersonating(engine, lifetime=60)

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 69).ok
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 70).violation == (
        "impersonation_expired"
    )
    for wrong in (601, 0, -1, True, 1.5, "60"):
        with pytest.raises(ValueError, match="lifetime"):
            engine.impersonate(
                staff_session(engine), STAFF, ALICE, DESK, reason="x", lifetime=wrong, now=NOW + 1
            )


def test_it_never_outlives_the_actors_own_session() -> None:
    engine = guard(absolute_timeout=1_000, idle_timeout=900, impersonation_lifetime=900)
    session = staff_session(engine)
    engine.evaluate(session, STAFF, DESK, now=NOW + 800)

    engine.impersonate(session, STAFF, ALICE, DESK, reason="late in the shift", now=NOW + 800)

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 999).ok
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 1_000).violation == (
        "impersonation_expired"
    )


def test_the_configured_lifetime_is_a_number_of_seconds() -> None:
    for wrong in (0, -5, True, 1.5, "900"):
        with pytest.raises(SessionConfigurationError):
            SessionArmorConfig(state_key=KEY, impersonation_lifetime=wrong)  # type: ignore[arg-type]
    # Longer than a session is allowed: the actor's own session is the limit.
    SessionArmorConfig(state_key=KEY, absolute_timeout=600, idle_timeout=300)


def test_ending_it_returns_the_actors_session_as_it_was(caplog) -> None:
    engine = guard()
    session = staff_session(engine)
    before = engine.evaluate(session, STAFF, DESK, now=NOW + 5).assurance
    engine.impersonate(session, STAFF, ALICE, DESK, reason="ticket 4711", now=NOW + 10)
    impersonated = engine.session_identifier(session, ALICE)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        verdict = engine.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 100)

    assert verdict.ok
    after = verdict.assurance
    assert after.subject_identifier == "staff-7" and after.impersonator is None
    # Not a second longer, and nothing more proven.
    assert after.established_at == before.established_at == NOW
    assert after.authentication == before.authentication == (("otp", NOW), ("pwd", NOW))
    # A new nonce: the impersonated state is not this session any more.
    assert after.session_identifier != before.session_identifier
    (event,) = audit(caplog)
    # A new nonce and no grant: it is not the user's session any more.
    assert engine.evaluate(dict(session), ALICE, DESK, now=NOW + 101).violation is not None
    assert (event["event"], event["uid"], event["actor"], event["why"], event["sid"]) == (
        "session.impersonation_ended",
        "alice",
        "staff-7",
        "ticket 4711",
        impersonated[:16],
    )


def test_the_actor_comes_back_only_while_their_own_session_would_still_live() -> None:
    engine = guard(absolute_timeout=1_000, idle_timeout=900)
    session = staff_session(engine)
    engine.impersonate(session, STAFF, ALICE, DESK, reason="x", now=NOW + 900)

    # The clocks agree at the deadline, so move one past the actor's own limit.
    with pytest.raises(PermissionError):
        engine.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 1_001)


def test_a_claim_the_actor_lost_while_impersonating_ends_their_session() -> None:
    engine = guard()
    session = impersonating(engine)
    demoted = SessionIdentity("staff-7", claims=("intern",))

    verdict = engine.end_impersonation(session, ALICE, demoted, DESK, now=NOW + 100)

    assert verdict.violation == "claim_drift" and session == {}


def test_only_the_named_actor_and_the_named_user_can_end_it() -> None:
    engine = guard()
    session = impersonating(engine)
    kept = dict(session)

    for target, actor in ((ALICE, BOB), (BOB, STAFF), (STAFF, STAFF)):
        with pytest.raises(PermissionError):
            engine.end_impersonation(session, target, actor, DESK, now=NOW + 20)
    with pytest.raises(PermissionError):
        engine.end_impersonation(session, ALICE, STAFF, ELSEWHERE, now=NOW + 20)
    assert session == kept

    ordinary = staff_session(engine)
    with pytest.raises(PermissionError):
        engine.end_impersonation(ordinary, STAFF, STAFF, DESK, now=NOW + 20)


# --- starting one -----------------------------------------------------------------------------


def test_starting_is_audited_with_the_reason(caplog) -> None:
    engine = guard()
    session = staff_session(engine)
    own = engine.session_identifier(session, STAFF)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine.impersonate(session, STAFF, ALICE, DESK, reason="  ticket 4711 ", now=NOW + 10)

    (event,) = audit(caplog)
    assert event == {
        "event": "session.impersonation_started",
        "uid": "alice",
        "actor": "staff-7",
        "sid": engine.session_identifier(session, ALICE)[:16],
        # The session of the actor's own that became this one.
        "actor_sid": own[:16],
        "why": "ticket 4711",
        "expires_at": int(NOW + 910),
        "ip_hash": event["ip_hash"],
    }
    assert event["ip_hash"]


def test_it_starts_only_from_the_actors_own_verified_session() -> None:
    engine = guard()

    for session, actor, client in (
        ({}, STAFF, DESK),  # no session
        (staff_session(engine), BOB, DESK),  # someone else's
        (staff_session(engine), STAFF, ELSEWHERE),  # another client
    ):
        kept = dict(session)
        with pytest.raises(PermissionError):
            engine.impersonate(session, actor, ALICE, client, reason="x", now=NOW + 10)
        assert session == kept

    expired = staff_session(engine)
    with pytest.raises(PermissionError):
        engine.impersonate(expired, STAFF, ALICE, DESK, reason="x", now=NOW + 99_999)


def test_an_impersonated_session_cannot_impersonate() -> None:
    engine = guard()
    session = impersonating(engine)
    kept = dict(session)

    with pytest.raises(PermissionError):
        engine.impersonate(session, ALICE, BOB, DESK, reason="deeper", now=NOW + 20)
    assert session == kept


def test_nobody_impersonates_themselves_and_a_reason_is_required() -> None:
    engine = guard()
    session = staff_session(engine)

    with pytest.raises(ValueError, match="themselves"):
        engine.impersonate(session, STAFF, SessionIdentity("staff-7"), DESK, reason="x", now=NOW)
    for wrong in ("", "   ", "x" * 201, "line\nbreak"):
        with pytest.raises(ValueError, match="reason"):
            engine.impersonate(session, STAFF, ALICE, DESK, reason=wrong, now=NOW + 1)
    with pytest.raises(TypeError, match="reason"):
        engine.impersonate(session, STAFF, ALICE, DESK, reason=None, now=NOW + 1)  # type: ignore[arg-type]
    assert engine.evaluate(session, STAFF, DESK, now=NOW + 2).ok


# --- the state cannot be edited ---------------------------------------------------------------


def test_removing_the_grant_does_not_make_an_ordinary_session() -> None:
    engine = guard()
    session = impersonating(engine)
    del session[grants.STATE_KEY], session[grants.MAC_KEY]

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).violation == (
        "state_integrity_failure"
    )


def test_half_a_grant_is_a_violation() -> None:
    engine = guard()
    for key in (grants.STATE_KEY, grants.MAC_KEY):
        session = impersonating(engine)
        del session[key]
        assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).violation in (
            "partial_security_state",
            "state_integrity_failure",
        )


@pytest.mark.parametrize(
    ("index", "value"),
    [
        (0, "someone-else"),  # the actor
        (1, NOW + 99_999),  # the deadline
        (2, "another reason"),
        (3, NOW - 5_000),  # when the actor's session started
        (4, "0" * 64),  # the actor's claims
        (5, [["hwk", NOW]]),  # what the actor had proven
    ],
)
def test_a_changed_grant_fails_its_mac(index: int, value: object) -> None:
    engine = guard()
    session = impersonating(engine)
    grant = list(session[grants.STATE_KEY])
    grant[index] = value
    session[grants.STATE_KEY] = grant

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).violation == (
        "state_integrity_failure"
    )


@pytest.mark.parametrize(
    "grant",
    [
        "staff-7",
        [],
        ["staff-7", NOW, "x", NOW, "m"],
        ["", NOW + 900, "x", NOW, "m", []],
        ["staff-7", "soon", "x", NOW, "m", []],
        ["staff-7", NOW + 900, "", NOW, "m", []],
        ["staff-7", NOW + 900, "x", True, "m", []],
        ["staff-7", NOW + 900, "x", NOW, 5, []],
        ["staff-7", NOW + 900, "x", NOW, "m", "otp"],
        ["staff-7", NOW + 900, "x", NOW, "m", [["OTP", NOW]]],
    ],
)
def test_a_malformed_grant_is_a_violation(grant: object) -> None:
    engine = guard()
    session = impersonating(engine)
    session[grants.STATE_KEY] = grant

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).violation == (
        "invalid_security_state"
    )


def test_a_grant_cannot_be_added_to_an_ordinary_session() -> None:
    engine = guard()
    donor = impersonating(engine)
    session: dict = {}
    engine.establish(session, ALICE, DESK, now=NOW)
    session[grants.STATE_KEY] = donor[grants.STATE_KEY]
    session[grants.MAC_KEY] = donor[grants.MAC_KEY]

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).violation == (
        "state_integrity_failure"
    )


def test_a_rotated_state_key_keeps_an_impersonation() -> None:
    old = guard()
    session = impersonating(old)
    rotated = SessionGuard(
        SessionArmorConfig(state_key="n" * 32, state_key_fallbacks=[KEY], require_establish=True)
    )

    assert rotated.evaluate(session, ALICE, DESK, now=NOW + 20).assurance.impersonator == "staff-7"
    # Re-signed: the retired key is no longer needed.
    alone = SessionGuard(SessionArmorConfig(state_key="n" * 32, require_establish=True))
    assert alone.evaluate(dict(session), ALICE, DESK, now=NOW + 30).ok
    # The actor's own claims are still signed with the retired key, which is
    # why a retired key stays a fallback for as long as a session can last.
    assert rotated.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 40).ok
    assert alone.evaluate(session, STAFF, DESK, now=NOW + 50).ok


# --- revocation and the registry --------------------------------------------------------------


def test_revoking_the_actors_sessions_ends_the_impersonation() -> None:
    revoked: dict[str, float] = {}
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True),
        sessions_valid_after=lambda identity: revoked.get(identity.subject),
    )
    session = impersonating(engine)
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).ok

    revoked["staff-7"] = NOW + 25

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 30).violation == "session_revoked"


def test_with_a_registry_it_lives_on_the_actors_record() -> None:
    engine = guard(registry=True, max_sessions=1)
    users: dict = {}
    engine.establish(users, ALICE, ELSEWHERE, now=NOW)
    session = impersonating(engine)

    # The user's only allowed session is still theirs, and lists as their only one.
    assert engine.evaluate(users, ALICE, ELSEWHERE, now=NOW + 20).ok
    assert len(engine.sessions("alice", now=NOW + 20)) == 1
    assert len(engine.sessions("staff-7", now=NOW + 20)) == 1
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).ok

    # Left alone only when asked; ending the actor's sessions ends it.
    assert engine.end_all_sessions("alice", end_impersonations=False) == 1
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 30).ok
    assert engine.end_all_sessions("staff-7") == 1
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 40).violation == "session_ended"


def test_with_a_registry_copies_of_the_replaced_state_stop_working() -> None:
    engine = guard(registry=True)
    session = staff_session(engine)
    own_copy = dict(session)
    engine.impersonate(session, STAFF, ALICE, DESK, reason="x", now=NOW + 10)
    impersonated_copy = dict(session)

    assert engine.evaluate(own_copy, STAFF, DESK, now=NOW + 20).violation == "session_ended"

    assert engine.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 30).ok
    assert engine.evaluate(impersonated_copy, ALICE, DESK, now=NOW + 40).violation == (
        "session_ended"
    )
    assert engine.evaluate(session, STAFF, DESK, now=NOW + 50).ok
    assert len(engine.sessions("staff-7", now=NOW + 50)) == 1


def test_expiry_and_sign_out_remove_the_actors_record() -> None:
    engine = guard(registry=True)
    session = impersonating(engine)
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 5_000).violation is not None
    assert engine.sessions("staff-7", now=NOW + 20) == ()

    session = impersonating(engine)
    assert engine.sign_out(session, ALICE) is True
    assert engine.sessions("staff-7", now=NOW + 20) == ()


def test_a_session_ended_in_between_cannot_start_an_impersonation() -> None:
    engine = guard(registry=True)
    session = staff_session(engine)
    engine.end_all_sessions("staff-7")

    with pytest.raises(PermissionError):
        engine.impersonate(session, STAFF, ALICE, DESK, reason="x", now=NOW + 10)


# --- the evidence type ------------------------------------------------------------------------


def test_evidence_refuses_an_impersonator_it_could_not_have() -> None:
    trusted = {
        "status": AssuranceStatus.TRUSTED,
        "reason": "validated",
        "subject_identifier": "alice",
        "session_identifier": "s",
        "established_at": 1.0,
        "verified_at": 3.0,
        "last_activity_at": 2.0,
    }
    ok = SessionAssurance(**trusted, impersonator="staff-7", impersonation_expires_at=9.0)
    assert ok.impersonated

    for wrong in (
        {"impersonator": "staff-7"},  # no deadline
        {"impersonation_expires_at": 9.0},  # no actor
        {"impersonator": "alice", "impersonation_expires_at": 9.0},  # themselves
        {"impersonator": "", "impersonation_expires_at": 9.0},
        {
            "impersonator": "staff-7",
            "impersonation_expires_at": 9.0,
            "authentication": (("pwd", 2.0),),
        },
    ):
        with pytest.raises((ValueError, TypeError)):
            SessionAssurance(**{**trusted, **wrong})
    with pytest.raises(ValueError):
        SessionAssurance(
            status=AssuranceStatus.UNVERIFIED,
            reason="x",
            impersonator="staff-7",
            impersonation_expires_at=9.0,
        )


# --- found in review: what must not turn it into an ordinary session --------------------------


def test_establishing_an_impersonated_session_is_refused_and_changes_nothing() -> None:
    engine = guard(registry=True)
    session = impersonating(engine)
    before = dict(session)

    # As the user (a second "login" of the same user) and as anyone else.
    for identity in (ALICE, STAFF, BOB):
        with pytest.raises(PermissionError, match="cannot be established"):
            engine.establish(session, identity, DESK, now=NOW + 20, authentication_methods=["otp"])
    assert session == before

    verdict = engine.evaluate(session, ALICE, DESK, now=NOW + 30)
    assert verdict.ok and verdict.assurance.impersonator == "staff-7"
    assert verdict.assurance.authentication_methods == ()
    assert len(engine.sessions("staff-7", now=NOW + 30)) == 1
    assert engine.sessions("alice", now=NOW + 30) == ()
    # It still ends when its time is up.
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 911).violation == grants.EXPIRED

    # A sign-in on a cleared mapping is an ordinary sign-in.
    session.clear()
    engine.establish(session, ALICE, DESK, now=NOW + 920)
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 921).assurance.impersonator is None


def test_half_a_grant_is_enough_to_refuse_establishing() -> None:
    engine = guard()
    for key in (grants.STATE_KEY, grants.MAC_KEY):
        session = impersonating(engine)
        del session[key]
        with pytest.raises(PermissionError):
            engine.establish(session, ALICE, DESK, now=NOW + 20)


def test_impersonating_needs_sessions_that_are_only_bound_at_sign_in() -> None:
    # With trust on first use, a session that lost its state would be bound
    # again as an ordinary session of the user.
    engine = SessionGuard(SessionArmorConfig(state_key=KEY))
    session: dict = {}
    engine.establish(session, STAFF, DESK, now=NOW)
    before = dict(session)

    with pytest.raises(SessionConfigurationError, match="require_establish=True"):
        engine.impersonate(session, STAFF, ALICE, DESK, reason="x", now=NOW + 10)

    assert session == before


def test_its_identifier_is_the_one_of_the_actors_record(caplog) -> None:
    engine = guard(registry=True)
    with caplog.at_level(logging.INFO, logger="security.audit"):
        session = impersonating(engine)
    evidence = engine.evaluate(session, ALICE, DESK, now=NOW + 20).assurance
    (record,) = engine.sessions("staff-7", now=NOW + 20)

    assert evidence.session_identifier == record.session_identifier
    assert engine.session_identifier(session, ALICE) == record.session_identifier
    (started,) = [e for e in audit(caplog) if e["event"] == "session.impersonation_started"]
    assert started["sid"] == record.session_identifier[:16]

    # So one impersonation can be ended from its audit line or its evidence.
    assert engine.end_session("alice", evidence.session_identifier) is False
    assert engine.end_session("staff-7", evidence.session_identifier) is True
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 30).violation == "session_ended"


def test_a_binding_change_that_is_only_observed_is_reported_at_the_switch(caplog) -> None:
    engine = guard(binding_enforcement="observe")
    session = staff_session(engine)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine.impersonate(session, STAFF, ALICE, ELSEWHERE, reason="x", now=NOW + 10)
        engine.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 20)

    events = [e["event"] for e in audit(caplog)]
    assert events.count("session.binding_changed") == 2
    assert events.index("session.binding_changed") < events.index("session.impersonation_started")


def test_a_switch_that_fails_half_way_leaves_no_session_and_no_record(monkeypatch) -> None:
    engine = guard(registry=True)
    session = impersonating(engine)

    def broken(*args, **kwargs):
        raise RuntimeError("the store failed")

    monkeypatch.setattr(engine, "_store_authentication", broken)
    with pytest.raises(RuntimeError, match="the store failed"):
        engine.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 20)

    # Not the user's, not the actor's with a new start: nobody's.
    assert not SessionGuard.has_state(session)
    assert engine.sessions("staff-7", now=NOW + 20) == ()
    for identity in (ALICE, STAFF):
        assert engine.evaluate(dict(session), identity, DESK, now=NOW + 21).violation == (
            "session_not_established"
        )


# --- found in review: ending the user's sessions ends an impersonation of the user -------------


def test_ending_the_users_sessions_ends_an_impersonation_of_the_user(caplog) -> None:
    engine = guard(registry=True)
    users: dict = {}
    engine.establish(users, ALICE, ELSEWHERE, now=NOW)
    session = impersonating(engine)
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).ok

    with caplog.at_level(logging.INFO, logger="security.audit"):
        # The number is of the user's own sessions.
        assert engine.end_all_sessions("alice", now=NOW + 25) == 1

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 30).violation == "session_ended"
    (ended,) = [entry for entry in audit(caplog) if entry["event"] == "session.ended"]
    assert (ended["uid"], ended["count"], ended["impersonations"]) == ("alice", 1, 1)
    # The actor's record went with the session, and nothing is left under the link.
    assert engine.sessions("staff-7", now=NOW + 40) == ()
    assert not engine._ledger.registry.records(link_subject(engine))


def test_a_changed_credential_signs_the_impersonator_out(caplog) -> None:
    engine = guard(registry=True)
    users: dict = {}
    engine.establish(users, ALICE, ELSEWHERE, now=NOW)
    session = impersonating(engine)
    keep = engine.session_identifier(users, ALICE)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert engine.credential_changed("alice", keep=keep, now=NOW + 15) == 0

    assert engine.evaluate(users, ALICE, ELSEWHERE, now=NOW + 20).ok
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).violation == "session_ended"
    (ended,) = [entry for entry in audit(caplog) if entry["event"] == "session.ended"]
    assert (ended["reason"], ended["count"], ended["impersonations"]) == (
        "credential_changed",
        0,
        1,
    )


def test_an_impersonated_session_that_makes_the_change_is_kept() -> None:
    engine = guard(registry=True)
    session = impersonating(engine)
    other = impersonating(engine)
    keep = engine.session_identifier(session, ALICE)

    assert engine.credential_changed("alice", keep=keep, now=NOW + 15) == 0
    assert engine.end_other_sessions("alice", keep, now=NOW + 15) == 0

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).ok
    assert engine.evaluate(other, ALICE, DESK, now=NOW + 20).violation == "session_ended"


def test_an_impersonation_of_someone_else_is_not_touched() -> None:
    engine = guard(registry=True)
    session = impersonating(engine)

    assert engine.end_all_sessions("bob") == 0
    assert engine.end_all_sessions("alice", end_impersonations=False) == 0

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).ok


def test_the_link_goes_when_the_impersonation_does() -> None:
    engine = guard(registry=True)
    link = link_subject(engine)
    records = engine._ledger.registry.records

    session = impersonating(engine)
    assert len(records(link)) == 1
    assert engine.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 20).ok
    assert not records(link)
    # Ending the user's sessions afterwards does not reach the actor's own.
    assert engine.end_all_sessions("alice", now=NOW + 25) == 0
    assert engine.evaluate(session, STAFF, DESK, now=NOW + 30).ok

    session = impersonating(engine)
    assert engine.sign_out(session, ALICE)
    assert not records(link)

    session = impersonating(engine)
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 5_000).violation is not None
    assert not records(link)


def test_a_link_does_not_count_towards_the_users_limit_or_list() -> None:
    engine = guard(registry=True, max_sessions=1)
    users: dict = {}
    engine.establish(users, ALICE, ELSEWHERE, now=NOW)
    first = impersonating(engine)
    colleague = SessionIdentity("staff-8")
    second: dict = {}
    engine.establish(second, colleague, DESK, now=NOW)
    engine.impersonate(second, colleague, ALICE, DESK, reason="ticket 4712", now=NOW + 10)

    # Two impersonations of one user, whose own limit is one session.
    assert engine.evaluate(users, ALICE, ELSEWHERE, now=NOW + 20).ok
    assert engine.evaluate(first, ALICE, DESK, now=NOW + 20).ok
    assert engine.evaluate(second, ALICE, DESK, now=NOW + 20).ok
    assert len(engine.sessions("alice", now=NOW + 20)) == 1


def test_a_rotated_state_key_keeps_the_link_and_it_still_ends() -> None:
    store = InMemorySessionRegistry()
    old = SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True), registry=store)
    session = impersonating(old)
    rotated = SessionGuard(
        SessionArmorConfig(state_key="n" * 32, state_key_fallbacks=[KEY], require_establish=True),
        registry=store,
    )

    assert rotated.evaluate(session, ALICE, DESK, now=NOW + 20).ok
    # It keeps the name the retired key gave it.
    assert len(store.records(link_subject(old))) == 1
    assert not store.records(link_subject(rotated))
    assert rotated.end_all_sessions("alice", now=NOW + 25) == 0
    assert rotated.evaluate(session, ALICE, DESK, now=NOW + 30).violation == "session_ended"


def test_a_link_stored_with_a_retired_key_is_ended_too() -> None:
    store = InMemorySessionRegistry()
    old = SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True), registry=store)
    session = impersonating(old)
    rotated = SessionGuard(
        SessionArmorConfig(state_key="n" * 32, state_key_fallbacks=[KEY], require_establish=True),
        registry=store,
    )

    # Before the session's next request: its link still has the retired key's name.
    assert rotated.end_all_sessions("alice", now=NOW + 25) == 0
    assert rotated.evaluate(session, ALICE, DESK, now=NOW + 20).violation == "session_ended"


def test_a_registry_that_fails_while_linking_leaves_no_session() -> None:
    engine = guard(registry=True)
    session = staff_session(engine)
    registry = engine._ledger.registry
    add = registry.add

    def failing(record):
        if record.subject == link_subject(engine):
            raise RuntimeError("down")
        add(record)

    registry.add = failing  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        engine.impersonate(session, STAFF, ALICE, DESK, reason="x", now=NOW + 10)

    assert not SessionGuard.has_state(session)
    assert engine.sessions("staff-7", now=NOW + 20) == ()


# --- found in a second review: links left behind, who asked -------------------------------------


def _ended(caplog) -> list[dict]:
    return [entry for entry in audit(caplog) if entry["event"] == "session.ended"]


def test_an_impersonation_that_is_over_is_not_counted_as_ended(caplog) -> None:
    over = NOW + 10 + 900
    for now, running in ((over - 1, 1), (over, 0), (over + 30, 0), (over + 5_000, 0)):
        engine = guard(registry=True)
        impersonating(engine)
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="security.audit"):
            assert engine.credential_changed("alice", now=now) == 0
        # From the moment its time is up, not from when the clocks must agree.
        assert [entry["impersonations"] for entry in _ended(caplog)] == [1] * running
        assert not engine._ledger.registry.records(link_subject(engine))


def test_a_shorter_absolute_timeout_does_not_end_a_running_impersonation() -> None:
    store = InMemorySessionRegistry()

    def server(**config) -> SessionGuard:
        return SessionGuard(
            SessionArmorConfig(state_key=KEY, require_establish=True, **config), registry=store
        )

    session = impersonating(server())
    # Deployed while it runs. Another impersonation of the same user is what
    # removes the user's dead links.
    shorter = server(absolute_timeout=3_600)
    other: dict = {}
    colleague = SessionIdentity("staff-8")
    shorter.establish(other, colleague, DESK, now=NOW + 20)
    shorter.impersonate(other, colleague, ALICE, DESK, reason="x", now=NOW + 20)

    assert shorter.evaluate(session, ALICE, DESK, now=NOW + 30).ok
    assert shorter.evaluate(other, ALICE, DESK, now=NOW + 30).ok


def test_the_link_is_dated_to_the_end_and_requests_do_not_write_it() -> None:
    class Counting(InMemorySessionRegistry):
        touched: list[str] = []

        def touch(self, subject: str, session_identifier: str, seen_at: float) -> None:
            self.touched.append(subject)
            super().touch(subject, session_identifier, seen_at)

    store = Counting()
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True, registry_touch_interval=0),
        registry=store,
    )
    session = impersonating(engine)
    store.touched.clear()

    assert engine.evaluate(session, ALICE, DESK, now=NOW + 200).ok
    (link,) = store.records(link_subject(engine))
    assert (link.established_at, link.last_seen_at) == (NOW + 10, NOW + 910)
    assert store.touched == ["staff-7"]


def test_a_session_that_finds_itself_ended_takes_its_link_with_it(caplog) -> None:
    engine = guard(registry=True)
    session = impersonating(engine)
    link = link_subject(engine)

    assert engine.end_session("staff-7", engine.session_identifier(session, ALICE))
    assert len(engine._ledger.registry.records(link)) == 1
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).violation == "session_ended"
    assert not engine._ledger.registry.records(link)

    caplog.clear()
    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert engine.credential_changed("alice", now=NOW + 30) == 0
    # Nothing ended, so nothing is written.
    assert _ended(caplog) == []


def test_the_event_names_who_asked_from_an_impersonated_session(caplog) -> None:
    engine = guard(registry=True)
    users: dict = {}
    engine.establish(users, ALICE, ELSEWHERE, now=NOW)
    session = impersonating(engine)
    keep = engine.session_identifier(session, ALICE)
    actor = engine.evaluate(session, ALICE, DESK, now=NOW + 20).assurance.impersonator

    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert engine.end_other_sessions("alice", keep, actor=actor, now=NOW + 20) == 1
    (ended,) = _ended(caplog)
    assert (ended["uid"], ended["actor"], ended["count"]) == ("alice", "staff-7", 1)

    caplog.clear()
    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine.establish(users, ALICE, ELSEWHERE, now=NOW + 21)
        engine.end_all_sessions("alice", end_impersonations=False, now=NOW + 22)
    assert "actor" not in _ended(caplog)[0]
    with pytest.raises(ValueError, match="actor"):
        engine.end_all_sessions("alice", actor="")


def test_ending_an_impersonation_that_was_ended_changes_nothing() -> None:
    engine = guard(registry=True)
    session = impersonating(engine)
    before = dict(session)
    assert engine.end_all_sessions("alice", now=NOW + 15) == 0

    with pytest.raises(PermissionError):
        engine.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 20)
    # Refused, and neither the session nor the actor's record was touched.
    assert session == before
    assert len(engine._ledger.registry.records("staff-7")) == 1
    # The session's own next request removes it.
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 20).violation == "session_ended"
    assert not engine._ledger.registry.records("staff-7")


def test_every_event_names_the_session_alike_after_a_key_rotation(caplog) -> None:
    store = InMemorySessionRegistry()
    old = SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True), registry=store)
    rotated = SessionGuard(
        SessionArmorConfig(state_key="n" * 32, state_key_fallbacks=[KEY], require_establish=True),
        registry=store,
    )

    with caplog.at_level(logging.INFO, logger="security.audit"):
        session = impersonating(old)
        name = old.session_identifier(session, ALICE)
        assert rotated.session_identifier(session, ALICE) == name
        evidence = rotated.evaluate(session, ALICE, DESK, now=NOW + 20).assurance
        assert evidence.session_identifier == name
        assert rotated.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 30).ok
    events = [e for e in audit(caplog) if e["event"].startswith("session.impersonation_")]
    assert [event["sid"] for event in events] == [name[:16]] * 2


def test_no_identity_can_have_a_subject_kept_for_links() -> None:
    engine = guard(registry=True)
    impersonating(engine)
    link = link_subject(engine)
    assert link.startswith("session-armor:impersonated:")
    squatter = SessionIdentity(link)

    with pytest.raises(ValueError, match="reserved"):
        engine.establish({}, squatter, DESK, now=NOW)
    for call in (
        lambda: engine.end_all_sessions(link),
        lambda: engine.end_other_sessions(link, "x" * 64),
        lambda: engine.credential_changed(link),
        lambda: engine.end_session(link, "x" * 64),
    ):
        with pytest.raises(ValueError, match="reserved"):
            call()
    assert len(engine._ledger.registry.records(link)) == 1
