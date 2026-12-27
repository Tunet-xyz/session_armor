"""Binding a session to the client's network instead of its exact address."""

from __future__ import annotations

import pytest

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor._primitives import binding_address, validate_binding_prefixes

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("alice", ("alice",))
UA = "TestAgent/1.0"


def guard(**options: object) -> SessionGuard:
    return SessionGuard(SessionArmorConfig(state_key=KEY, **options))  # type: ignore[arg-type]


def client(address: str) -> ClientContext:
    return ClientContext(remote_addr=address, user_agent=UA)


def signed_in(engine: SessionGuard, address: str) -> dict[str, object]:
    session: dict[str, object] = {}
    engine.establish(session, ALICE, client(address), now=NOW)
    return session


@pytest.mark.parametrize(
    ("address", "v4", "v6", "expected"),
    [
        ("203.0.113.7", 32, 128, "203.0.113.7"),
        ("203.0.113.7", 24, 128, "203.0.113.0/24"),
        ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", 32, 128, "2001:db8:1:2:aaaa:bbbb:cccc:dddd"),
        ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", 32, 64, "2001:db8:1:2::/64"),
        ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", 24, 128, "2001:db8:1:2:aaaa:bbbb:cccc:dddd"),
        # A dual-stack socket's IPv4 peer follows the IPv4 prefix.
        ("::ffff:203.0.113.7", 24, 64, "203.0.113.0/24"),
        ("", 24, 64, ""),
        ("not-an-address", 24, 64, "not-an-address"),
    ],
)
def test_binding_address(address: str, v4: int, v6: int, expected: str) -> None:
    assert binding_address(address, v4, v6) == expected


@pytest.mark.parametrize(
    ("v4", "v6"),
    [(23, 128), (33, 128), (32, 47), (32, 129), (True, 128), (32, "64"), (24.0, 64)],
)
def test_prefixes_outside_the_allowed_range_are_refused(v4: object, v6: object) -> None:
    with pytest.raises(ValueError, match="binding prefix"):
        validate_binding_prefixes(v4, v6)
    with pytest.raises(SessionConfigurationError, match="binding prefix"):
        SessionArmorConfig(state_key=KEY, bind_ipv4_prefix=v4, bind_ipv6_prefix=v6)  # type: ignore[arg-type]


def test_the_default_binds_to_the_exact_address() -> None:
    engine = guard()
    session = signed_in(engine, "2001:db8:1:2::10")

    moved = engine.evaluate(session, ALICE, client("2001:db8:1:2::11"), now=NOW + 1)

    assert moved.violation == "fingerprint_mismatch"


def test_an_ipv6_client_keeps_its_session_inside_its_network_and_loses_it_outside() -> None:
    engine = guard(bind_ipv6_prefix=64)
    session = signed_in(engine, "2001:db8:1:2:aaaa::1")

    inside = engine.evaluate(session, ALICE, client("2001:db8:1:2:ffff::9"), now=NOW + 1)
    assert inside.ok and inside.assurance.binding_factors == ("ip", "user_agent")

    outside = engine.evaluate(session, ALICE, client("2001:db8:1:3::1"), now=NOW + 2)
    assert outside.violation == "fingerprint_mismatch"


def test_an_ipv4_prefix_applies_to_ipv4_only() -> None:
    engine = guard(bind_ipv4_prefix=24)
    v4 = signed_in(engine, "203.0.113.7")
    v6 = signed_in(engine, "2001:db8:1:2::10")

    assert engine.evaluate(v4, ALICE, client("203.0.113.200"), now=NOW + 1).ok
    assert engine.evaluate(dict(v4), ALICE, client("203.0.114.7"), now=NOW + 1).violation == (
        "fingerprint_mismatch"
    )
    assert engine.evaluate(v6, ALICE, client("2001:db8:1:2::11"), now=NOW + 1).violation == (
        "fingerprint_mismatch"
    )


def test_a_network_binding_still_requires_the_same_user_agent() -> None:
    engine = guard(bind_ipv6_prefix=64)
    session = signed_in(engine, "2001:db8:1:2::10")
    other = ClientContext(remote_addr="2001:db8:1:2::10", user_agent="Other/2.0")

    assert engine.evaluate(session, ALICE, other, now=NOW + 1).violation == "fingerprint_mismatch"


def test_a_session_bound_to_an_exact_address_survives_the_switch_to_a_network() -> None:
    session = signed_in(guard(), "2001:db8:1:2::10")
    exact_mac = session["_sa_binding_mac"]
    engine = guard(bind_ipv6_prefix=64)

    # Same address: the exact binding verifies and is re-signed as a network.
    assert engine.evaluate(session, ALICE, client("2001:db8:1:2::10"), now=NOW + 1).ok
    assert session["_sa_binding_mac"] != exact_mac
    # From now on the session moves inside its network.
    assert engine.evaluate(session, ALICE, client("2001:db8:1:2::99"), now=NOW + 2).ok


def test_the_switch_does_not_admit_an_old_session_from_another_address() -> None:
    session = signed_in(guard(), "2001:db8:1:2::10")
    engine = guard(bind_ipv6_prefix=64)

    # Not yet re-signed, so only the exact address it was bound to is accepted.
    moved = engine.evaluate(session, ALICE, client("2001:db8:1:2::99"), now=NOW + 1)

    assert moved.violation == "fingerprint_mismatch"


def test_the_exact_fallback_also_accepts_a_retired_key() -> None:
    old = SessionGuard(SessionArmorConfig(state_key="o" * 32))
    session: dict[str, object] = {}
    old.establish(session, ALICE, client("2001:db8:1:2::10"), now=NOW)
    engine = guard(bind_ipv6_prefix=64, state_key_fallbacks=("o" * 32,))

    assert engine.evaluate(session, ALICE, client("2001:db8:1:2::10"), now=NOW + 1).ok
    # Re-signed with the current key and the network: the old key is no longer needed.
    current = guard(bind_ipv6_prefix=64)
    assert current.evaluate(session, ALICE, client("2001:db8:1:2::77"), now=NOW + 2).ok


def test_tightening_back_to_exact_ends_sessions_bound_to_a_network() -> None:
    session = signed_in(guard(bind_ipv6_prefix=64), "2001:db8:1:2::10")

    verdict = guard().evaluate(session, ALICE, client("2001:db8:1:2::10"), now=NOW + 1)

    assert verdict.violation == "fingerprint_mismatch"


def test_prefixes_have_no_effect_when_the_address_is_not_bound() -> None:
    engine = guard(bind_ip=False, bind_ipv6_prefix=64)
    session = signed_in(engine, "2001:db8:1:2::10")

    verdict = engine.evaluate(session, ALICE, client("2001:db8:9:9::1"), now=NOW + 1)

    assert verdict.ok and verdict.assurance.binding_factors == ("user_agent",)


def test_an_address_factor_the_caller_supplies_is_bound_by_network_too() -> None:
    # As in the Django adapter: an "ip" factor is the client's address, however
    # it reached the engine.
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, bind_ip=False, bind_ipv6_prefix=64)
    )
    identity = SessionIdentity("alice", ("alice",))
    home = ClientContext(user_agent="UA", factors={"ip": "2001:db8:1:2::10"})
    same_network = ClientContext(user_agent="UA", factors={"ip": "2001:db8:1:2:aaaa::1"})
    elsewhere = ClientContext(user_agent="UA", factors={"ip": "2001:db8:1:3::10"})
    session: dict[str, object] = {}
    engine.establish(session, identity, home, now=1_000.0)

    assert engine.evaluate(dict(session), identity, same_network, now=1_001.0).ok
    assert engine.evaluate(dict(session), identity, elsewhere, now=1_001.0).violation == (
        "fingerprint_mismatch"
    )
