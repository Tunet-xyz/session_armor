"""Sign-outs an identity provider orders: what each protocol says, and who is signed out.

The payloads marked with their source are copied from the specifications and
from the providers' own documentation. Only their times are moved.
"""

from __future__ import annotations

import copy
import functools
import json
import logging
from collections.abc import Iterator

import pytest

from session_armor import (
    ClientContext,
    InMemorySessionRegistry,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    SessionLimitExceeded,
)
from session_armor.identity_provider import (
    ACCOUNT_DISABLED,
    CREDENTIAL_CHANGE,
    MAX_SIGNAL_BYTES,
    SESSION_ENDING_EVENTS,
    SESSION_REVOKED,
    VERIFICATION,
    BackChannelLogout,
    GlobalTokenRevocation,
    ProviderSession,
    ProviderSessionEnded,
    ProviderSignal,
    ProviderUnavailable,
    SecurityEvents,
    SignalError,
)

from .provider_tokens import EVENT, FORM, JSON, Provider, form

NOW = 1_800_000_000.0
ISSUER = "https://server.example.com"
CLIENT = "s6BhdRkqt3"
LOGOUT = "http://schemas.openid.net/event/backchannel-logout"
DESK = ClientContext(remote_addr="192.0.2.7", user_agent="Desk/1.0")
ALICE, BOB = SessionIdentity("alice"), SessionIdentity("bob")
SID = "08a5019c-17e1-4977-8f42-65a12843ea02"
SUB = "248289761001"

# OpenID Connect Back-Channel Logout 1.0, section 2.4.
LOGOUT_TOKEN = {
    "iss": ISSUER,
    "sub": SUB,
    "aud": CLIENT,
    "iat": NOW - 1,
    "exp": NOW + 120,
    "jti": "bWJq",
    "sid": SID,
    "events": {LOGOUT: {}},
}


class Site:
    """An application with a session registry, and what it logged."""

    def __init__(self, **config) -> None:
        self.registry = InMemorySessionRegistry()
        self.guard = SessionGuard(
            SessionArmorConfig(state_key="k" * 32, require_establish=True, **config),
            registry=self.registry,
        )
        self.provider = Provider()

    def sign_in(
        self,
        identity: SessionIdentity = ALICE,
        *,
        subject: str | None = SUB,
        session_id: str | None = None,
        issuer: str = ISSUER,
        ago: float = 60,
        at: float | None = None,
    ) -> dict[str, object]:
        """A session that began ``ago`` seconds ago, or at ``at``."""

        started = NOW - ago if at is None else at
        session: dict[str, object] = {}
        provider = (
            None if subject is None else ProviderSession(issuer, subject, started - 1, session_id)
        )
        self.guard.establish(session, identity, DESK, now=started, provider=provider)
        return session

    def alive(self, session: dict[str, object], identity: SessionIdentity = ALICE) -> bool:
        return self.guard.evaluate(copy.deepcopy(session), identity, DESK, now=NOW + 1).ok

    def logout(self, claims: dict[str, object] | None = None, *, typ="logout+jwt", **options):
        """Deliver a logout token to a receiver made for it."""

        options.setdefault("verify", self.provider.verify)
        receiver = BackChannelLogout(self.guard, issuer=ISSUER, audience=CLIENT, **options)
        token = self.provider.token(LOGOUT_TOKEN if claims is None else claims, typ)
        return receiver.handle(FORM, form(token), now=NOW)

    def event(self, claims: dict[str, object], *, typ="secevent+jwt", **options):
        """Deliver a security event to a receiver made for it."""

        options.setdefault("verify", self.provider.verify)
        options.setdefault("issuer", claims["iss"])
        options.setdefault("audience", claims["aud"])
        authorization = options.pop("authorization", None)
        receiver = SecurityEvents(self.guard, **options)
        return receiver.handle(
            EVENT,
            self.provider.token(claims, typ).encode(),
            authorization=authorization,
            now=NOW,
        )


@pytest.fixture
def site() -> Site:
    return Site()


@pytest.fixture
def audit(caplog) -> Iterator[list[dict]]:
    """Every audit event written during the test, parsed."""

    caplog.set_level(logging.INFO, "security.audit")

    class Events(list):
        def __iter__(self):
            return iter(
                json.loads(record.args[1])
                for record in caplog.records
                if record.name == "security.audit"
            )

    yield Events()


def answer(response) -> tuple[int, dict[str, str]]:
    return response.status, json.loads(response.body) if response.body else {}


# --- a sign-in says where it came from ---------------------------------------------------------


def test_a_provider_session_is_read_from_the_claims_of_an_id_token() -> None:
    claims = {"iss": ISSUER, "sub": SUB, "iat": 1_311_280_970, "sid": SID, "aud": CLIENT}

    assert ProviderSession.from_id_token(claims) == ProviderSession(
        ISSUER, SUB, 1_311_280_970.0, SID
    )
    del claims["sid"]
    assert ProviderSession.from_id_token(claims).session_id is None


@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("iss", None),
        ("iss", ""),
        ("sub", None),
        ("sub", 7),
        ("sub", "s" * 1_025),
        ("iat", None),
        ("iat", "1311280970"),
        ("iat", True),
        ("iat", -1),
        ("iat", float("nan")),
        ("iat", float("inf")),
        ("iat", 10**400),
        ("sid", ""),
        ("sid", 7),
    ],
)
def test_claims_that_name_no_sign_in_are_refused(claim: str, value: object) -> None:
    claims = {"iss": ISSUER, "sub": SUB, "iat": 1_311_280_970, "sid": SID, claim: value}

    with pytest.raises(ValueError, match=claim):
        ProviderSession.from_id_token(claims)


def test_a_token_that_nobody_decoded_is_not_taken_for_its_claims(site) -> None:
    with pytest.raises(TypeError, match="verified claims"):
        ProviderSession.from_id_token(site.provider.token({"iss": ISSUER}))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="issued_at"):
        ProviderSession(ISSUER, SUB, float("nan"))
    with pytest.raises(ValueError, match="session_id"):
        ProviderSession(ISSUER, SUB, 1.0, "")


def test_the_record_holds_digests_and_not_what_the_provider_calls_the_user(site) -> None:
    site.sign_in(session_id=SID)

    (record,) = site.guard.sessions("alice", now=NOW)

    assert record.provider is not None
    assert record.provider.issued_at == NOW - 61
    for digest in (record.provider.subject, record.provider.session):
        assert len(digest) == 64 and int(digest, 16)
    assert SUB not in repr(record) and SID not in repr(record) and ISSUER not in repr(record)


def test_a_sign_in_can_only_name_a_provider_where_a_registry_can_find_it() -> None:
    provider = ProviderSession(ISSUER, SUB, NOW)
    without = SessionGuard(SessionArmorConfig(state_key="k" * 32))
    session: dict[str, object] = {"kept": 1}

    with pytest.raises(SessionConfigurationError, match="no session registry"):
        without.establish(session, ALICE, DESK, provider=provider)

    class Older(InMemorySessionRegistry):
        """One written before registries could be asked for a provider."""

        provider_records = None  # type: ignore[assignment]

    guard = SessionGuard(
        SessionArmorConfig(state_key="k" * 32, require_establish=True), registry=Older()
    )
    guard.establish({}, ALICE, DESK)
    with pytest.raises(SessionConfigurationError, match="provider_records"):
        guard.establish(session, ALICE, DESK, provider=provider)
    with pytest.raises(SessionConfigurationError, match="provider_records"):
        BackChannelLogout(guard, issuer=ISSUER, audience=CLIENT, verify=Provider().verify)
    with pytest.raises(TypeError, match="ProviderSession"):
        guard.establish(session, ALICE, DESK, provider={"iss": ISSUER})  # type: ignore[arg-type]
    assert session == {"kept": 1}


# --- back-channel logout -----------------------------------------------------------------------


def test_a_logout_token_ends_the_sessions_of_that_session_and_no_other(site, audit) -> None:
    named = site.sign_in(session_id=SID)
    same_browser_again = site.sign_in(session_id=SID, ago=30)
    another = site.sign_in(session_id="another")
    somebody = site.sign_in(BOB, subject="bob-at-idp", session_id="third")
    names = [site.guard.session_identifier(s, ALICE)[:16] for s in (named, same_browser_again)]
    began = [entry for entry in audit if entry["event"] == "session.established"]
    assert [entry["issuer"] for entry in began] == [ISSUER] * 4
    assert [entry["sid"] for entry in began][:2] == names

    response = site.logout()

    assert (response.status, response.body) == (200, b"")
    assert response.headers["Cache-Control"] == "no-store"
    assert not site.alive(named) and not site.alive(same_browser_again)
    assert site.alive(another) and site.alive(somebody, BOB)
    ended, signal = [
        entry
        for entry in audit
        if entry["event"] not in ("session.established", "session.terminated")
    ]
    assert sorted(ended.pop("sids")) == sorted(names)
    assert ended == {
        "event": "session.ended",
        "reason": "identity_provider",
        "uid": "alice",
        "sid": None,
        "count": 2,
        "signal": "bWJq",
    }
    assert signal == {
        "event": "session.provider_signal",
        "type": "backchannel-logout",
        "issuer": ISSUER,
        "signal": "bWJq",
        "issued_at": NOW - 1,
        "count": 2,
    }


def test_a_session_that_does_not_say_which_one_it_came_from_ends_with_its_user(site) -> None:
    unknown = site.sign_in()
    other_way_in = site.sign_in(subject=None)

    assert site.logout().status == 200

    assert not site.alive(unknown), "nobody can tell that it was not the one"
    assert site.alive(other_way_in), "it did not come from this provider"


def test_a_logout_token_without_a_session_ends_all_the_user_has_from_this_provider(site) -> None:
    sessions = [site.sign_in(session_id=name) for name in (SID, "another", None)]
    elsewhere = site.sign_in(issuer="https://other.example.com")
    password = site.sign_in(subject=None)
    claims = {name: value for name, value in LOGOUT_TOKEN.items() if name != "sid"}

    assert site.logout(claims).status == 200

    assert [site.alive(session) for session in sessions] == [False, False, False]
    assert site.alive(elsewhere) and site.alive(password)


def test_find_users_extends_a_logout_to_every_session_of_the_user(site) -> None:
    sessions = [
        site.sign_in(session_id="another"),
        site.sign_in(subject=None),
        site.sign_in(issuer="https://other.example.com"),
    ]
    asked = []

    def find_users(identifier):
        asked.append(dict(identifier))
        return "alice"

    named_session = site.logout(find_users=find_users)
    assert named_session.status == 200 and asked == []
    assert all(site.alive(session) for session in sessions), "one session was named, not these"

    claims = {name: value for name, value in LOGOUT_TOKEN.items() if name != "sid"}
    assert site.logout(claims, find_users=find_users).status == 200

    assert asked == [{"format": "iss_sub", "iss": ISSUER, "sub": SUB}]
    assert not any(site.alive(session) for session in sessions)


def test_a_token_with_only_a_session_needs_no_user(site) -> None:
    named, unknown = site.sign_in(session_id=SID), site.sign_in()
    claims = {name: value for name, value in LOGOUT_TOKEN.items() if name != "sub"}

    assert site.logout(claims).status == 200

    assert not site.alive(named)
    assert site.alive(unknown), "the token names no user it could be tied to"


def test_a_logout_of_someone_who_is_not_signed_in_succeeds(site, audit) -> None:
    assert site.logout().status == 200

    (signal,) = audit
    assert (signal["event"], signal["count"]) == ("session.provider_signal", 0)


def test_a_logout_sent_again_does_not_end_what_was_signed_in_since(site) -> None:
    site.sign_in(session_id=SID)
    token = site.provider.token(LOGOUT_TOKEN, "logout+jwt")
    receiver = BackChannelLogout(
        site.guard, issuer=ISSUER, audience=CLIENT, verify=site.provider.verify
    )
    assert receiver.handle(FORM, form(token), now=NOW).status == 200
    since = site.sign_in(session_id=SID, at=NOW + 30)
    also_since = site.sign_in(at=NOW + 30)

    # A provider delivers twice, or someone who recorded the token does.
    assert receiver.handle(FORM, form(token), now=NOW + 60).status == 200

    later = NOW + 61
    for session in (since, also_since):
        assert site.guard.evaluate(session, ALICE, DESK, now=later).ok


@pytest.mark.parametrize("typ", ["logout+jwt", "LOGOUT+JWT", "application/logout+jwt", "JWT", None])
def test_the_type_of_a_logout_token_is_only_recommended(site, typ) -> None:
    session = site.sign_in(session_id=SID)

    assert site.logout(typ=typ).status == 200
    assert not site.alive(session)


# The final text of September 2022 asked for no expiry, the one of December
# 2023 does. Providers written against the first send none:
# https://www.ory.com/docs/oauth2-oidc/oidc-logout (its example, copied)
HYDRA_TOKEN = {
    "iss": ISSUER,
    "aud": CLIENT,
    "iat": NOW - 1,
    "jti": "bWJq",
    "sid": SID,
    "events": {LOGOUT: {}},
}
# https://docs.goauthentik.io/add-secure-apps/providers/oauth2/frontchannel_and_backchannel_logout/
# (the claims it lists)
AUTHENTIK_TOKEN = {**HYDRA_TOKEN, "sub": SUB}


@pytest.mark.parametrize("claims", [HYDRA_TOKEN, AUTHENTIK_TOKEN])
@pytest.mark.parametrize("typ", ["JWT", "logout+jwt"])
def test_a_logout_token_needs_no_expiry(site, claims, typ) -> None:
    session, other = site.sign_in(session_id=SID), site.sign_in(session_id="another")

    assert site.logout(claims, typ=typ).status == 200
    assert not site.alive(session) and site.alive(other)


@pytest.mark.parametrize("claims", [HYDRA_TOKEN, AUTHENTIK_TOKEN])
def test_a_logout_token_without_an_expiry_is_no_use_to_whoever_kept_it(site, claims) -> None:
    old = {**claims, "iat": NOW - 1_200}
    before = site.sign_in(session_id=SID, ago=1_201)
    # The same name for a session at the provider, so that only the time differs.
    since = site.sign_in(session_id=SID, ago=1_100)
    assert site.alive(before) and site.alive(since)

    for _ in range(3):
        assert site.logout(old).status == 200

    assert site.alive(since) and not site.alive(before)


def test_members_a_provider_adds_do_not_matter(site) -> None:
    session = site.sign_in(session_id=SID)
    # Keycloak marks a logout that covers offline sessions; Auth0 adds a trace.
    claims = {
        **LOGOUT_TOKEN,
        "aud": [CLIENT, "another"],
        "trace_id": "1b2c",
        "events": {LOGOUT: {}, "revoke_offline_access": True},
    }
    receiver = BackChannelLogout(
        site.guard, issuer=ISSUER, audience=CLIENT, verify=site.provider.verify
    )
    body = form(site.provider.token(claims, "logout+jwt"), other="value")

    assert receiver.handle(f"{FORM}; charset=UTF-8", body, now=NOW).status == 200
    assert not site.alive(session)


def _without(*names: str) -> dict[str, object]:
    return {name: value for name, value in LOGOUT_TOKEN.items() if name not in names}


@pytest.mark.parametrize(
    ("claims", "why"),
    [
        (_without("iss"), "issued by someone else"),
        ({**LOGOUT_TOKEN, "iss": "https://server.example.com/"}, "issued by someone else"),
        ({**LOGOUT_TOKEN, "iss": [ISSUER]}, "issued by someone else"),
        (_without("aud"), "another recipient"),
        ({**LOGOUT_TOKEN, "aud": "someone-else"}, "another recipient"),
        ({**LOGOUT_TOKEN, "aud": []}, "another recipient"),
        ({**LOGOUT_TOKEN, "aud": {CLIENT: 1}}, "another recipient"),
        (_without("iat"), "time of issue"),
        ({**LOGOUT_TOKEN, "iat": str(NOW)}, "time of issue"),
        ({**LOGOUT_TOKEN, "iat": NOW + 61}, "time of issue"),
        ({**LOGOUT_TOKEN, "exp": NOW - 60}, "expired"),
        ({**LOGOUT_TOKEN, "exp": None}, "expiry"),
        ({**LOGOUT_TOKEN, "exp": "2030-01-01"}, "expiry"),
        (_without("jti"), "jti"),
        ({**LOGOUT_TOKEN, "jti": ""}, "jti"),
        (_without("events"), "not a logout token"),
        ({**LOGOUT_TOKEN, "events": [LOGOUT]}, "not a logout token"),
        ({**LOGOUT_TOKEN, "events": {"https://example.com/other": {}}}, "not a logout token"),
        ({**LOGOUT_TOKEN, "events": {LOGOUT: True}}, "not a logout token"),
        ({**LOGOUT_TOKEN, "nonce": "n-0S6_WzA2Mj"}, "nonce"),
        ({**LOGOUT_TOKEN, "nonce": None}, "nonce"),
        (_without("sub", "sid"), "neither a user nor a session"),
        ({**LOGOUT_TOKEN, "sub": 7}, "sub"),
        ({**LOGOUT_TOKEN, "sid": ["x"]}, "sid"),
        ({**LOGOUT_TOKEN, "sid": None}, "sid"),
    ],
)
def test_a_logout_token_that_breaks_a_rule_ends_nothing(site, caplog, claims, why) -> None:
    sessions = [site.sign_in(session_id=SID), site.sign_in()]

    status, content = answer(site.logout(claims))

    assert status == 400
    assert content["error"] == "invalid_request" and why in content["error_description"]
    assert all(site.alive(session) for session in sessions)
    refused = [record for record in caplog.records if "refused" in record.getMessage()]
    assert [record.levelname for record in refused] == ["WARNING"]


@pytest.mark.parametrize(
    ("header", "why"),
    [
        ({"alg": "none"}, "not signed"),
        ({"alg": "NONE"}, "not signed"),
        ({"alg": None}, "not signed"),
        ({"typ": "secevent+jwt"}, "logout+jwt"),
        ({"typ": "at+jwt"}, "logout+jwt"),
        ({"typ": 7}, "logout+jwt"),
        ({"crit": ["b64"]}, "extensions"),
    ],
)
def test_a_token_of_another_kind_is_refused_before_its_signature_is_checked(
    site, header, why
) -> None:
    session = site.sign_in(session_id=SID)
    receiver = BackChannelLogout(
        site.guard, issuer=ISSUER, audience=CLIENT, verify=site.provider.verify
    )

    response = receiver.handle(FORM, form(site.provider.token(LOGOUT_TOKEN, **header)), now=NOW)

    status, content = answer(response)
    assert status == 400 and why in content["error_description"]
    assert site.provider.verified == 0 and site.alive(session)


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        (FORM, b""),
        (FORM, b"logout_token="),
        (FORM, b"logout_token=not.a.token%21"),
        (FORM, b"logout_token=e30.e30."),
        (FORM, b"logout_token=e30.e30.e30"),
        (FORM, b"logout_token=W10.e30.e30"),
        (FORM, b"logout_token=x.e30.e30"),
        (FORM, b"logout_token=%ff"),
        (FORM, b"logout_token=\xff"),
        (FORM, b"&".join(b"a=%d" % number for number in range(60))),
        (JSON, None),
        (None, None),
        ("multipart/form-data; boundary=x", None),
        (FORM, b"logout_token=" + b"e" * MAX_SIGNAL_BYTES),
    ],
)
def test_a_request_without_one_token_is_refused(site, content_type, body) -> None:
    session = site.sign_in(session_id=SID)
    receiver = BackChannelLogout(
        site.guard, issuer=ISSUER, audience=CLIENT, verify=site.provider.verify
    )
    token = site.provider.token(LOGOUT_TOKEN)

    response = receiver.handle(content_type, form(token) if body is None else body, now=NOW)

    assert response.status == 400 and response.headers["Content-Type"] == "application/json"
    assert site.provider.verified == 0 and site.alive(session)


def test_two_tokens_in_one_request_are_none(site) -> None:
    session = site.sign_in(session_id=SID)
    receiver = BackChannelLogout(
        site.guard, issuer=ISSUER, audience=CLIENT, verify=site.provider.verify
    )
    body = form(site.provider.token(LOGOUT_TOKEN))

    assert receiver.handle(FORM, body + b"&" + body, now=NOW).status == 400
    assert site.alive(session)


def test_a_header_with_a_repeated_member_is_refused(site) -> None:
    from .provider_tokens import encoded

    header = encoded(b'{"alg":"none","alg":"HS256"}')
    receiver = BackChannelLogout(
        site.guard, issuer=ISSUER, audience=CLIENT, verify=lambda token: LOGOUT_TOKEN
    )

    assert receiver.handle(FORM, form(f"{header}.e30.e30"), now=NOW).status == 400


def test_a_forged_token_ends_nothing(site, caplog) -> None:
    session = site.sign_in(session_id=SID)
    forged = Provider(b"somebody else's signing key").token(LOGOUT_TOKEN, "logout+jwt")
    receiver = BackChannelLogout(
        site.guard, issuer=ISSUER, audience=CLIENT, verify=site.provider.verify
    )

    status, content = answer(receiver.handle(FORM, form(forged), now=NOW))

    assert status == 400 and "signature" in content["error_description"]
    assert site.alive(session)
    assert forged not in caplog.text


@pytest.mark.parametrize("claims", [None, "claims", [LOGOUT_TOKEN], True])
def test_a_verify_that_returns_no_claims_vouches_for_nothing(site, claims) -> None:
    session = site.sign_in(session_id=SID)

    assert site.logout(verify=lambda token: claims).status == 400
    assert site.alive(session)


# --- failures on this side ---------------------------------------------------------------------


class KeysUnavailable(Exception):
    """As a JWT library wraps a connection that failed."""


def _failing_to_connect(token: str):
    try:
        raise TimeoutError("the provider's keys")
    except TimeoutError as error:
        raise KeysUnavailable("could not fetch the keys") from error


def _unavailable(token: str):
    raise ProviderUnavailable("the breaker is open")


EVENT_FOR_ALICE = {
    "iss": ISSUER,
    "jti": "24c63fb56e5a2d77a6b512616ca9fa24",
    "iat": NOW - 1,
    "aud": CLIENT,
    "sub_id": {"format": "iss_sub", "iss": ISSUER, "sub": SUB},
    "events": {SESSION_REVOKED: {}},
}


@pytest.mark.parametrize("verify", [_failing_to_connect, _unavailable])
def test_a_provider_is_told_to_try_again_when_its_keys_cannot_be_fetched(
    site, caplog, verify
) -> None:
    session = site.sign_in(session_id=SID)

    status, content = answer(site.logout(verify=verify))
    assert status == 400 and content["error"] == "server_error"
    assert site.event(EVENT_FOR_ALICE, verify=verify).status == 503

    assert site.alive(session)
    assert {record.levelname for record in caplog.records} == {"ERROR"}


def test_a_registry_that_fails_is_never_reported_as_a_logout(site, caplog) -> None:
    site.sign_in(session_id=SID)

    def broken(key):
        raise ConnectionError("the registry")

    site.registry.provider_records = broken

    assert answer(site.logout())[1]["error"] == "server_error"
    assert site.event(EVENT_FOR_ALICE).status == 503
    errors = [record for record in caplog.records if record.levelname == "ERROR"]
    assert len(errors) == 2 and all("still be alive" in error.getMessage() for error in errors)


def test_what_ended_before_a_registry_failed_is_audited(site, audit) -> None:
    sessions = [site.sign_in(session_id=SID, ago=ago) for ago in (60, 50)]
    remove, removed = site.registry.remove, []

    def once(subject, identifier):
        if removed:
            raise ConnectionError("the registry")
        removed.append(identifier)
        return remove(subject, identifier)

    site.registry.remove = once

    assert site.logout().status == 400

    site.registry.remove = remove
    assert sorted(site.alive(session) for session in sessions) == [False, True]
    ended = [entry for entry in audit if entry["event"] == "session.ended"]
    assert [(entry["count"], entry["sid"]) for entry in ended] == [(1, removed[0][:16])]


def test_a_session_established_again_is_still_one_from_that_sign_in(site) -> None:
    session = site.sign_in(session_id=SID)

    # For example to start its timeouts again. Nobody said where it comes from.
    site.guard.establish(session, ALICE, DESK, now=NOW - 30)

    assert site.alive(session)
    assert site.logout().status == 200
    assert not site.alive(session)


def test_a_session_kept_going_outlasts_what_a_sign_in_may_take() -> None:
    site = Site(absolute_timeout=1_800, idle_timeout=900)
    session = site.sign_in(session_id=SID, at=NOW - 5_000)

    for ago in (4_200, 3_400, 2_600, 1_800, 1_000, 200):
        assert site.guard.evaluate(session, ALICE, DESK, now=NOW - ago).ok
        site.guard.establish(session, ALICE, DESK, now=NOW - ago)

    # It was here all the time: a signal would have ended it, and still does.
    assert site.alive(session)
    assert site.logout().status == 200
    assert not site.alive(session)


def test_a_session_established_again_from_another_sign_in_is_from_that_one(site) -> None:
    session = site.sign_in(session_id=SID)
    site.guard.establish(
        session, ALICE, DESK, now=NOW - 30, provider=ProviderSession(ISSUER, SUB, NOW - 31, "new")
    )

    site.guard.end_provider_sessions(ISSUER, session_id=SID, now=NOW)
    assert site.alive(session)
    site.guard.end_provider_sessions(ISSUER, session_id="new", now=NOW)
    assert not site.alive(session)


def test_the_next_user_of_a_browser_does_not_inherit_the_sign_in(site) -> None:
    session = site.sign_in(session_id=SID)

    site.guard.establish(session, BOB, DESK, now=NOW - 30)

    assert site.logout().status == 200
    assert site.alive(session, BOB)


# --- a sign-in under way -------------------------------------------------------------------------


def prune(site: Site, now: float) -> None:
    """What a scheduled job does with a registry that lasts."""

    site.guard.prune_sessions(now=now)


def expire(site: Site, now: float) -> None:
    """What a registry does whose records expire by themselves."""

    for records in list(site.registry._records.values()):
        for record in list(records.values()):
            if now > site.guard.config.record_expires_at(record):
                site.registry.remove(record.subject, record.session_identifier)


@pytest.mark.parametrize("forget", [prune, expire])
@pytest.mark.parametrize("absolute_timeout", [1_800, 28_800, 2_592_000])
@pytest.mark.parametrize("named", [{"session_id": SID}, {"subject": SUB}, {"users": ["alice"]}])
def test_an_id_token_from_before_a_sign_out_is_never_good_again(
    named, absolute_timeout, forget
) -> None:
    site = Site(absolute_timeout=absolute_timeout, idle_timeout=900)
    site.guard.end_provider_sessions(ISSUER, issued_at=NOW, now=NOW, **named)

    later = NOW
    while later < NOW + min(absolute_timeout, 86_400) * 1.5:
        later += absolute_timeout / 7 if absolute_timeout < 86_400 else 9_000
        forget(site, later)
        for issued in (NOW - 30, NOW, NOW + 5):
            with pytest.raises(ProviderSessionEnded):
                site.guard.establish(
                    {},
                    ALICE,
                    DESK,
                    now=later,
                    provider=ProviderSession(ISSUER, SUB, issued, SID),
                )


@pytest.mark.parametrize(("absolute_timeout", "longest"), [(1_800, 1_800), (2_592_000, 86_400)])
def test_a_sign_in_may_take_as_long_as_its_end_is_remembered(absolute_timeout, longest) -> None:
    site = Site(absolute_timeout=absolute_timeout, idle_timeout=900)
    signed_in: dict[str, object] = {}
    site.guard.establish(
        signed_in, ALICE, DESK, now=NOW, provider=ProviderSession(ISSUER, SUB, NOW - longest)
    )
    assert site.alive(signed_in)

    # Nobody could tell any more whether the provider has ended this one.
    session = copy.deepcopy(signed_in)
    with pytest.raises(ProviderSessionEnded, match="too long ago"):
        site.guard.establish(
            session, ALICE, DESK, now=NOW, provider=ProviderSession(ISSUER, SUB, NOW - longest - 1)
        )

    # It leaves nothing behind that would pass for a session.
    assert session == {} and site.guard.sessions("alice", now=NOW) == ()


def test_a_time_that_is_not_in_seconds_is_an_error(site) -> None:
    milliseconds = ProviderSession(ISSUER, SUB, NOW * 1_000, SID)

    # No signal would ever reach this session.
    with pytest.raises(ValueError, match="seconds"):
        site.guard.establish({}, ALICE, DESK, now=NOW, provider=milliseconds)
    # This would keep the user from ever signing in again.
    with pytest.raises(ValueError, match="seconds"):
        site.guard.end_provider_sessions(ISSUER, subject=SUB, issued_at=NOW * 1_000, now=NOW)

    assert site.registry._records == {}
    site.sign_in(at=NOW)


def test_a_provider_whose_clock_is_ahead_is_understood(site) -> None:
    ahead: dict[str, object] = {}
    site.guard.establish(
        ahead, ALICE, DESK, now=NOW, provider=ProviderSession(ISSUER, SUB, NOW + 590, SID)
    )

    assert site.guard.end_provider_sessions(ISSUER, subject=SUB, issued_at=NOW + 595, now=NOW) == 1


@pytest.mark.parametrize("sid", [SID, None])
def test_a_sign_in_the_provider_ended_before_it_was_complete_is_refused(site, sid) -> None:
    assert site.logout().status == 200
    session: dict[str, object] = {"basket": [1]}

    with pytest.raises(ProviderSessionEnded):
        site.guard.establish(
            session,
            ALICE,
            DESK,
            now=NOW + 5,
            provider=ProviderSession(ISSUER, SUB, NOW - 10, sid),
        )

    assert session == {"basket": [1]}
    assert site.guard.sessions("alice", now=NOW + 5) == ()


def test_other_sign_ins_of_the_user_are_not(site) -> None:
    assert site.logout().status == 200

    for provider in (
        ProviderSession(ISSUER, SUB, NOW - 10, "another"),  # from another session there
        ProviderSession(ISSUER, "someone", NOW - 10, None),  # another user there
        ProviderSession("https://other.example.com", SUB, NOW - 10, SID),
        ProviderSession(ISSUER, SUB, NOW + 30, SID),  # signed in there after the signal
        None,
    ):
        session: dict[str, object] = {}
        site.guard.establish(session, ALICE, DESK, now=NOW + 40, provider=provider)
        assert site.guard.evaluate(session, ALICE, DESK, now=NOW + 41).ok


def test_a_signal_for_a_user_covers_their_sign_ins_through_any_provider(site) -> None:
    site.guard.end_provider_sessions(ISSUER, users=["alice"], issued_at=NOW, now=NOW)

    with pytest.raises(ProviderSessionEnded):
        site.guard.establish(
            {},
            ALICE,
            DESK,
            now=NOW + 5,
            provider=ProviderSession("https://other.example.com", "x", NOW - 10),
        )


def test_a_refused_sign_in_still_reports_the_session_it_made_room_for(audit) -> None:
    site = Site(max_sessions=1)
    old = site.sign_in(subject=None)
    site.logout()

    with pytest.raises(ProviderSessionEnded):
        site.guard.establish(
            {}, ALICE, DESK, now=NOW + 5, provider=ProviderSession(ISSUER, SUB, NOW - 10)
        )

    assert not site.alive(old)
    assert "session_limit" in [entry.get("reason") for entry in audit]


def test_a_sign_in_beyond_the_limit_is_refused_for_that(audit) -> None:
    site = Site(max_sessions=1, session_limit_action="refuse")
    site.sign_in(subject=None)

    with pytest.raises(SessionLimitExceeded):
        site.guard.establish(
            {}, ALICE, DESK, now=NOW, provider=ProviderSession(ISSUER, SUB, NOW - 10)
        )


# --- security events ------------------------------------------------------------------------------

# CAEP 1.0, session-revoked, figures 3 to 5; "txn" and the reasons shortened.
CAEP_ISSUER = "https://idp.example.com/123456789/"
CAEP_USER = "99beb27c-c1c2-4955-882a-e0dc4996fcbc"
CAEP_SID = "dMTlD|1600802906337.16|16008.16"
CAEP = {
    "iss": CAEP_ISSUER,
    "jti": "24c63fb56e5a2d77a6b512616ca9fa24",
    "iat": NOW - 1,
    "aud": "https://sp.example.com/caep",
    "txn": "8675309",
}
CAEP_SESSION = {
    **CAEP,
    "sub_id": {"format": "opaque", "id": CAEP_SID},
    "events": {SESSION_REVOKED: {"event_timestamp": 1615304991}},
}
CAEP_COMPLEX = {
    **CAEP,
    "sub_id": {
        "format": "complex",
        "session": {"format": "opaque", "id": CAEP_SID},
        "user": {"format": "iss_sub", "iss": CAEP_ISSUER, "sub": CAEP_USER},
        "tenant": {"format": "opaque", "id": "123456789"},
    },
    "events": {
        SESSION_REVOKED: {
            "initiating_entity": "policy",
            "reason_admin": {"en": "Landspeed Policy Violation: C076E82F"},
            "event_timestamp": 1615304991,
        }
    },
}
CAEP_DEVICE = {
    **CAEP,
    "sub_id": {
        "format": "complex",
        "user": {"format": "iss_sub", "iss": CAEP_ISSUER, "sub": CAEP_USER},
        "device": {
            "format": "iss_sub",
            "iss": CAEP_ISSUER,
            "sub": "e9297990-14d2-42ec-a4a9-4036db86509a",
        },
        "tenant": {"format": "opaque", "id": "123456789"},
    },
    "events": {SESSION_REVOKED: {"initiating_entity": "policy"}},
}


def caep_sessions(site) -> list[dict[str, object]]:
    """The named session, one that does not say which it is, and another."""

    return [
        site.sign_in(subject=CAEP_USER, issuer=CAEP_ISSUER, session_id=session_id)
        for session_id in (CAEP_SID, None, "another")
    ]


@pytest.mark.parametrize(
    ("claims", "alive"),
    [
        (CAEP_SESSION, [False, True, True]),
        (CAEP_COMPLEX, [False, False, True]),
        # The device means nothing here: every session of the user may be on it.
        (CAEP_DEVICE, [False, False, False]),
    ],
)
def test_the_session_revoked_events_of_caep(site, audit, claims, alive) -> None:
    sessions = caep_sessions(site)

    response = site.event(claims)

    assert (response.status, response.body) == (202, b"")
    assert [site.alive(session) for session in sessions] == alive
    signal = next(entry for entry in audit if entry["event"] == "session.provider_signal")
    assert (signal["type"], signal["count"]) == ("session-revoked", alive.count(False))


# https://developer.okta.com/docs/reference/ssf-transmitter-sets/
OKTA_REVOKED = {
    "iss": "https://org.okta.com",
    "jti": "24c63fb56e5a2d77a6b512616ca9fa24",
    "iat": int(NOW - 1),
    "aud": "https://sp.example.com/caep",
    "events": {
        SESSION_REVOKED: {
            "subject": {
                "format": "iss_sub",
                "iss": "https://org.okta.com",
                "sub": "okta-user-id1",
            },
            "reason_admin": {"en": "User logout from Okta"},
            "event_timestamp": 1615304991643,
        }
    },
}
OKTA_CREDENTIAL = {
    **OKTA_REVOKED,
    "events": {
        CREDENTIAL_CHANGE: {
            **OKTA_REVOKED["events"][SESSION_REVOKED],
            "credential_type": "fido2-roaming",
            "change_type": "create",
        }
    },
}


def test_an_event_as_okta_sends_it(site) -> None:
    session = site.sign_in(subject="okta-user-id1", issuer="https://org.okta.com")
    somebody = site.sign_in(BOB, subject="okta-user-id2", issuer="https://org.okta.com")

    assert site.event(OKTA_REVOKED).status == 202
    assert not site.alive(session) and site.alive(somebody, BOB)


def test_a_changed_credential_ends_sessions_only_where_that_was_asked_for(site) -> None:
    session = site.sign_in(subject="okta-user-id1", issuer="https://org.okta.com")
    seen: list[ProviderSignal] = []

    assert site.event(OKTA_CREDENTIAL, on_signal=seen.append).status == 202
    assert site.alive(session), "the user added a second factor"
    assert seen[0].signal_type == "credential-change" and seen[0].ended == 0
    assert seen[0].events[CREDENTIAL_CHANGE]["change_type"] == "create"

    ending = SESSION_ENDING_EVENTS | {CREDENTIAL_CHANGE}
    assert site.event(OKTA_CREDENTIAL, ending_events=ending).status == 202
    assert not site.alive(session)


# https://developers.google.com/identity/protocols/risc
GOOGLE = {
    "iss": "https://accounts.google.com/",
    "aud": "123456789-abcedfgh.apps.googleusercontent.com",
    "iat": NOW - 1,
    "jti": "756E69717565206964656E746966696572",
    "events": {
        ACCOUNT_DISABLED: {
            "subject": {
                "subject_type": "iss-sub",
                "iss": "https://accounts.google.com/",
                "sub": "7375626A656374",
            },
            "reason": "hijacking",
        }
    },
}


def test_an_event_as_google_sends_it(site) -> None:
    # Google's ID tokens write the issuer without the slash its events have.
    issuer = "https://accounts.google.com"
    session = site.sign_in(subject="7375626A656374", issuer=issuer)
    with_slash = site.sign_in(subject="7375626A656374", issuer=issuer + "/")

    refused = site.event(GOOGLE, issuer=issuer, require_type=False, typ="JWT")
    assert answer(refused)[1]["err"] == "invalid_issuer" and site.alive(session)

    accepted = site.event(
        GOOGLE, issuer=issuer, issuer_aliases=[issuer + "/"], require_type=False, typ="JWT"
    )

    assert accepted.status == 202
    assert not site.alive(session) and not site.alive(with_slash)


def test_a_token_that_does_not_say_it_is_an_event_is_refused_unless_that_is_allowed(site) -> None:
    session = site.sign_in(session_id=SID)

    for typ in ("JWT", None, "logout+jwt"):
        status, content = answer(site.event(EVENT_FOR_ALICE, typ=typ))
        assert (status, content["err"]) == (400, "invalid_request")
    assert site.event(EVENT_FOR_ALICE, typ="logout+jwt", require_type=False).status == 400
    # Without a type it must not look like a token of another kind.
    for claim in ({"exp": NOW + 60}, {"sub": SUB}):
        claims = {**EVENT_FOR_ALICE, **claim}
        assert site.event(claims, typ="JWT", require_type=False).status == 400
    assert site.alive(session)

    assert site.event({**EVENT_FOR_ALICE, "exp": NOW - 900}).status == 202
    assert not site.alive(session)


def test_an_address_is_for_the_application_to_resolve(site, caplog) -> None:
    sessions = [site.sign_in(session_id=SID), site.sign_in(subject=None)]
    claims = {**EVENT_FOR_ALICE, "sub_id": {"format": "email", "email": "alice@example.com"}}

    assert site.event(claims).status == 202
    assert all(site.alive(session) for session in sessions)
    (error,) = [record for record in caplog.records if record.levelname == "ERROR"]
    assert "find_users" in error.getMessage() and "email" in error.getMessage()
    assert "alice@example.com" not in caplog.text

    users = {"alice@example.com": "alice"}
    seen: list[ProviderSignal] = []
    response = site.event(
        claims,
        find_users=lambda identifier: users.get(identifier["email"]),
        on_signal=seen.append,
    )

    assert response.status == 202
    assert not any(site.alive(session) for session in sessions)
    assert (seen[0].users, seen[0].ended) == (("alice",), 2)


def test_an_event_about_somebody_unknown_is_no_error(site, caplog) -> None:
    claims = {**EVENT_FOR_ALICE, "sub_id": {"format": "email", "email": "eve@example.com"}}

    assert site.event(claims, find_users=lambda identifier: None).status == 202
    assert [record for record in caplog.records if record.levelname == "ERROR"] == []


def test_every_name_of_a_user_is_looked_up(site) -> None:
    sessions = [site.sign_in(ALICE, subject=None), site.sign_in(BOB, subject="b")]
    claims = {
        **EVENT_FOR_ALICE,
        "sub_id": {
            "format": "aliases",
            "identifiers": [
                {"format": "email", "email": "alice@example.com"},
                {"format": "phone_number", "phone_number": "+12065550100"},
                {"format": "iss_sub", "iss": ISSUER, "sub": "b"},
            ],
        },
    }
    asked = []

    def find_users(identifier):
        asked.append(identifier["format"])
        return ["alice"] if identifier["format"] == "email" else []

    assert site.event(claims, find_users=find_users).status == 202

    assert asked == ["email", "phone_number", "iss_sub"]
    assert not site.alive(sessions[0]) and not site.alive(sessions[1], BOB)


@pytest.mark.parametrize(
    ("subject", "alive"),
    [
        # A bare name of a user, for events that are not about a session.
        ({"format": "opaque", "id": SUB}, [False, False]),
        # A user somewhere else, who has the same name there.
        ({"format": "iss_sub", "iss": "https://other.example.com", "sub": SUB}, [True, True]),
        ({"format": "complex", "user": {"format": "opaque", "id": SUB}}, [False, False]),
        # A session named as the provider names its users.
        (
            {
                "format": "complex",
                "user": {"format": "iss_sub", "iss": ISSUER, "sub": "x"},
                "session": {"format": "iss_sub", "iss": ISSUER, "sub": SID},
            },
            [False, True],
        ),
        # A session that cannot be recognised: the whole user it is.
        (
            {
                "format": "complex",
                "user": {"format": "iss_sub", "iss": ISSUER, "sub": SUB},
                "session": {"format": "uri", "uri": "urn:session:7"},
            },
            [False, False],
        ),
    ],
)
def test_whom_a_subject_names(site, subject, alive) -> None:
    sessions = [site.sign_in(session_id=SID), site.sign_in()]
    claims = {**EVENT_FOR_ALICE, "sub_id": subject, "events": {ACCOUNT_DISABLED: {}}}

    assert site.event(claims).status == 202
    assert [site.alive(session) for session in sessions] == alive


@pytest.mark.parametrize(
    "subject",
    [
        None,
        "alice",
        {},
        {"format": ""},
        {"format": 7},
        {"format": "iss_sub", "iss": ISSUER},
        {"format": "iss_sub", "iss": ISSUER, "sub": ""},
        {"format": "email"},
        {"format": "opaque", "id": 7},
        {"format": "aliases"},
        {"format": "aliases", "identifiers": []},
        {"format": "aliases", "identifiers": [{"format": "email", "email": "a@b"}] * 21},
        {"format": "aliases", "identifiers": ["alice"]},
        {"format": "complex", "user": "alice"},
        {"format": "complex", "user": {"format": "opaque", "id": "x"}, "session": 7},
    ],
)
def test_an_event_without_a_usable_subject_is_refused(site, subject) -> None:
    session = site.sign_in(session_id=SID)

    status, content = answer(site.event({**EVENT_FOR_ALICE, "sub_id": subject}))

    assert (status, content["err"]) == (400, "invalid_request")
    assert site.alive(session)


@pytest.mark.parametrize(
    "events", [None, {}, [SESSION_REVOKED], {SESSION_REVOKED: True}, {SESSION_REVOKED: None}]
)
def test_a_token_without_an_event_is_refused(site, events) -> None:
    status, content = answer(site.event({**EVENT_FOR_ALICE, "events": events}))

    assert (status, content["err"]) == (400, "invalid_request")


def test_an_event_nobody_acts_on_is_acknowledged(site) -> None:
    session = site.sign_in(session_id=SID)
    kind = "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"

    assert site.event({**EVENT_FOR_ALICE, "events": {kind: {}}}).status == 202
    assert site.event({**EVENT_FOR_ALICE, "events": {kind: {}}, "sub_id": None}).status == 202
    assert site.alive(session)


def test_two_names_of_one_event_are_one_event(site) -> None:
    session = site.sign_in(session_id=SID)
    seen: list[ProviderSignal] = []
    events = {"https://vendor.example.com/logout": {"detail": 1}, SESSION_REVOKED: {}}

    response = site.event({**EVENT_FOR_ALICE, "events": events}, on_signal=seen.append)

    assert response.status == 202 and not site.alive(session)
    assert seen[0].signal_type == "session-revoked" and set(seen[0].events) == set(events)


# OpenID Shared Signals Framework 1.0, figure 7.
VERIFICATION_EVENT = {
    "jti": "123456",
    "iss": "https://transmitter.example.com",
    "aud": ["receiver.example.com/web", "receiver.example.com/mobile"],
    "iat": NOW - 1,
    "txn": "8675309",
    "sub_id": {"format": "opaque", "id": "72e6991badb44e08a69672960053b342"},
    "events": {VERIFICATION: {"state": "VGhpcyBpcyBhbiBleGFtcGxlIHN0YXRlIHZhbHVlLgo="}},
}


def test_a_verification_event_reaches_the_application_which_may_refuse_it(site) -> None:
    expected = ["VGhpcyBpcyBhbiBleGFtcGxlIHN0YXRlIHZhbHVlLgo="]

    def on_signal(signal: ProviderSignal) -> None:
        if signal.events[VERIFICATION]["state"] not in expected:
            raise SignalError("invalid_state", "This is not the state that was asked for.")

    options = {"audience": "receiver.example.com/web", "on_signal": on_signal}
    assert site.event(VERIFICATION_EVENT, **options).status == 202

    expected.clear()
    response = site.event(VERIFICATION_EVENT, **options)
    assert answer(response) == (
        400,
        {"err": "invalid_state", "description": "This is not the state that was asked for."},
    )
    assert response.headers["Content-Language"] == "en"


def test_a_request_without_the_agreed_header_never_reaches_verify(site) -> None:
    session = site.sign_in(session_id=SID)
    agreed = "Bearer c2VjcmV0LW9mLXRoZS1zdHJlYW0"

    for sent in (None, "", "Bearer x", agreed + " ", "Bearer \udcff"):
        status, content = answer(
            site.event(EVENT_FOR_ALICE, authorization_header=agreed, authorization=sent)
        )
        assert (status, content["err"]) == (400, "authentication_failed")
    assert site.provider.verified == 0 and site.alive(session)

    response = site.event(EVENT_FOR_ALICE, authorization_header=agreed, authorization=agreed)
    assert response.status == 202 and not site.alive(session)


@pytest.mark.parametrize(
    ("content_type", "body"),
    [(FORM, None), (JSON, None), (None, None), (EVENT, b""), (EVENT, b"\xff"), (EVENT, b"{}")],
)
def test_a_request_that_is_not_an_event_is_refused(site, content_type, body) -> None:
    receiver = SecurityEvents(
        site.guard, issuer=ISSUER, audience=CLIENT, verify=site.provider.verify
    )
    token = site.provider.token(EVENT_FOR_ALICE, "secevent+jwt").encode()

    status, content = answer(
        receiver.handle(content_type, token if body is None else body, now=NOW)
    )

    assert (status, content["err"]) == (400, "invalid_request")


def test_each_refusal_has_the_code_the_provider_expects(site) -> None:
    forged = Provider(b"somebody else's signing key")
    for options, code in (
        ({"issuer": "https://other.example.com"}, "invalid_issuer"),
        ({"audience": "someone-else"}, "invalid_audience"),
        ({"verify": forged.verify}, "invalid_key"),
    ):
        assert answer(site.event(EVENT_FOR_ALICE, **options))[1]["err"] == code


# --- global token revocation ------------------------------------------------------------------------

ENDPOINT = "https://app.example.com/oauth/global-token-revocation"
OKTA = "https://org.okta.com"
# https://developer.okta.com/docs/guides/oin-universal-logout-overview/
OKTA_BEARER = {
    "jti": "f5641763544a7b24b08e4f74045",
    "iss": OKTA,
    "sub": "client-id-of-the-app",
    "aud": ENDPOINT,
    "exp": NOW + 300,
    "nbf": NOW - 300,
    "iat": NOW,
}
BY_EMAIL = {"sub_id": {"format": "email", "email": "user@example.com"}}
PEOPLE = {"user@example.com": "alice", "e193177dfdc52e3dd03f78c": "alice"}


def find_person(identifier):
    return PEOPLE.get(identifier.get("email") or identifier.get("id"))


def revoke(
    site, content=BY_EMAIL, claims=OKTA_BEARER, *, typ="global-token-revocation+jwt", **more
):
    options = {"find_users": find_person, "verify": site.provider.verify, **more}
    receiver = GlobalTokenRevocation(site.guard, issuer=OKTA, audience=ENDPOINT, **options)
    return receiver.handle(
        JSON,
        json.dumps(content).encode(),
        authorization=f"Bearer {site.provider.token(claims, typ)}",
        now=NOW,
    )


@pytest.mark.parametrize(
    "content", [BY_EMAIL, {"sub_id": {"format": "opaque", "id": "e193177dfdc52e3dd03f78c"}}]
)
def test_a_revocation_ends_everything_the_user_has(site, audit, content) -> None:
    sessions = [site.sign_in(subject=None), site.sign_in(session_id=SID)]
    somebody = site.sign_in(BOB, subject=None)
    seen: list[ProviderSignal] = []

    response = revoke(site, content, on_signal=seen.append)

    assert (response.status, response.body) == (204, b"")
    assert not any(site.alive(session) for session in sessions) and site.alive(somebody, BOB)
    assert (seen[0].signal_type, seen[0].users, seen[0].ended) == (
        "global-token-revocation",
        ("alice",),
        2,
    )
    ended = next(entry for entry in audit if entry["event"] == "session.ended")
    assert (ended["uid"], ended["count"], ended["signal"]) == ("alice", 2, OKTA_BEARER["jti"])


def test_a_revocation_by_the_providers_own_name_needs_no_lookup(site) -> None:
    mine = site.sign_in(subject="00u1", issuer=OKTA)
    password = site.sign_in(subject=None)
    content = {"sub_id": {"format": "iss_sub", "iss": OKTA, "sub": "00u1"}}

    assert revoke(site, content, find_users=None).status == 204
    assert not site.alive(mine) and site.alive(password)


def test_a_revocation_token_works_once(site) -> None:
    site.sign_in(subject=None)
    assert revoke(site).status == 204
    since = site.sign_in(at=NOW + 100, subject=None)

    # Its signature does not cover whom the request names.
    response = revoke(site, {"sub_id": {"format": "opaque", "id": "e193177dfdc52e3dd03f78c"}})

    assert response.status == 401 and response.headers["WWW-Authenticate"] == "Bearer"
    assert "used before" in answer(response)[1]["error_description"]
    assert site.guard.evaluate(since, ALICE, DESK, now=NOW + 101).ok


def _refusing(signal: ProviderSignal) -> None:
    raise SignalError("forbidden", "Not this one.")


@pytest.mark.parametrize(
    ("content", "options", "status"),
    [
        ({"sub_id": {"format": "email", "email": "eve@example.com"}}, {}, 404),
        ({"sub_id": {"format": "email"}}, {}, 400),
        ([], {}, 400),
        (BY_EMAIL, {"on_signal": _refusing}, 403),
    ],
)
def test_a_revocation_token_is_used_up_whatever_became_of_the_request(
    site, content, options, status
) -> None:
    session = site.sign_in(BOB, subject=None)
    assert revoke(site, content, **options).status == status

    # Whoever finds the token in a log could otherwise name anybody with it.
    everybody = {"find_users": lambda identifier: "bob"}
    assert revoke(site, **everybody).status == 401
    assert site.alive(session, BOB)


@pytest.mark.parametrize("forget", [prune, expire])
def test_a_used_revocation_token_is_remembered_until_it_expires(forget) -> None:
    site = Site(absolute_timeout=120, idle_timeout=61)
    site.guard.provider_signal_seen(OKTA, "f5641", remember_until=NOW + 300, now=NOW)

    forget(site, NOW + 299)
    assert site.guard.provider_signal_seen(OKTA, "f5641", now=NOW + 299)

    # And not for good.
    forget(site, NOW + 300 + 120 + 61 + 60 + 61)
    assert site.registry._records == {}


def test_a_revocation_that_failed_may_be_sent_again(site) -> None:
    session = site.sign_in(subject=None)
    remove = site.registry.remove

    def broken(subject, identifier):
        raise ConnectionError("the registry")

    site.registry.remove = broken
    assert revoke(site).status == 422

    site.registry.remove = remove
    assert revoke(site).status == 204 and not site.alive(session)


def test_a_provider_learns_that_there_is_no_such_user(site) -> None:
    content = {"sub_id": {"format": "email", "email": "eve@example.com"}}

    response = revoke(site, content)

    assert (response.status, answer(response)[1]["error"]) == (404, "not_found")


@pytest.mark.parametrize(
    ("change", "typ"),
    [
        ({"aud": ENDPOINT + "/"}, "global-token-revocation+jwt"),
        ({"iss": ISSUER}, "global-token-revocation+jwt"),
        ({"exp": NOW - 61}, "global-token-revocation+jwt"),
        ({"exp": NOW + 90_000}, "global-token-revocation+jwt"),
        ({"exp": None}, "global-token-revocation+jwt"),
        ({"nbf": NOW + 300}, "global-token-revocation+jwt"),
        ({"nbf": "now"}, "global-token-revocation+jwt"),
        ({"jti": None}, "global-token-revocation+jwt"),
        ({}, "logout+jwt"),
    ],
)
def test_a_revocation_that_is_not_authenticated_ends_nothing(site, change, typ) -> None:
    session = site.sign_in(subject=None)

    response = revoke(site, claims={**OKTA_BEARER, **change}, typ=typ)

    assert response.status == 401 and answer(response)[1]["error"] == "unauthorized"
    assert site.alive(session)


@pytest.mark.parametrize(
    "authorization", [None, "", "Bearer", "Basic abc", "Bearer a b", "Bearer x"]
)
def test_a_revocation_needs_a_bearer_token(site, authorization) -> None:
    receiver = GlobalTokenRevocation(
        site.guard, issuer=OKTA, audience=ENDPOINT, verify=site.provider.verify
    )

    response = receiver.handle(
        JSON, json.dumps(BY_EMAIL).encode(), authorization=authorization, now=NOW
    )

    assert response.status == 401 and site.provider.verified == 0


@pytest.mark.parametrize(
    "content",
    [
        {},
        [],
        {"sub_id": None},
        {"sub_id": {"format": "email"}},
        {"sub_id": {"format": "complex", "user": {"format": "email", "email": "a@b"}}},
    ],
)
def test_a_revocation_that_names_nobody_is_malformed(site, content) -> None:
    response = revoke(site, content)

    assert (response.status, answer(response)[1]["error"]) == (400, "invalid_request")


def test_a_revocation_by_a_name_nobody_can_look_up_is_unsupported(site) -> None:
    assert revoke(site, find_users=None).status == 400


@pytest.mark.parametrize("content_type", [None, FORM, "text/json"])
def test_a_revocation_is_json(site, content_type) -> None:
    receiver = GlobalTokenRevocation(
        site.guard,
        issuer=OKTA,
        audience=ENDPOINT,
        verify=site.provider.verify,
        find_users=find_person,
    )

    response = receiver.handle(
        content_type,
        json.dumps(BY_EMAIL).encode(),
        authorization=f"bearer {site.provider.token(OKTA_BEARER)}",
        now=NOW,
    )

    assert response.status == 400


# --- what the application does with a signal ---------------------------------------------------------


def test_the_application_hears_of_a_signal_once_the_sessions_are_over(site) -> None:
    session = site.sign_in(session_id=SID)
    seen = []

    def on_signal(signal: ProviderSignal) -> None:
        seen.append((signal, site.alive(session)))

    assert site.logout(on_signal=on_signal).status == 200

    ((signal, alive),) = seen
    assert not alive
    assert signal == ProviderSignal(
        signal_type="backchannel-logout",
        issuer=ISSUER,
        signal_id="bWJq",
        issued_at=NOW - 1,
        subject={"format": "iss_sub", "iss": ISSUER, "sub": SUB},
        session_id=SID,
        users=(),
        ended=1,
        events={LOGOUT: {}},
    )


def test_a_signal_the_application_could_not_act_on_is_sent_again(site, caplog) -> None:
    session = site.sign_in(session_id=SID)

    def on_signal(signal: ProviderSignal) -> None:
        raise RuntimeError("the queue is down")

    assert site.event(EVENT_FOR_ALICE, on_signal=on_signal).status == 503
    assert not site.alive(session), "that much was done"
    assert "the queue is down" in caplog.text


def test_a_hook_that_returns_a_coroutine_has_not_run(site, caplog) -> None:
    session = site.sign_in(session_id=SID)

    response = site.logout(on_signal=lambda signal: _coroutine(signal))

    # The refresh tokens it was to revoke are still good: that is no success.
    assert response.status == 400 and answer(response)[1]["error"] == "server_error"
    assert "ERROR" in [record.levelname for record in caplog.records]
    assert not site.alive(session)


def test_users_are_what_find_users_returns_each_once(site) -> None:
    claims = {**EVENT_FOR_ALICE, "sub_id": {"format": "email", "email": "a@example.com"}}
    for answered, users in (
        ("alice", ("alice",)),
        (["alice", "bob", "alice"], ("alice", "bob")),
        (iter(["bob"]), ("bob",)),
        ([], ()),
        (None, ()),
    ):
        seen: list[ProviderSignal] = []
        response = site.event(
            claims, find_users=lambda identifier, it=answered: it, on_signal=seen.append
        )
        assert response.status == 202 and seen[0].users == users


@pytest.mark.parametrize("users", ["session-armor:provider-ended:x", "", 7])
def test_a_lookup_that_names_no_user_of_yours_is_an_error(site, users) -> None:
    claims = {**EVENT_FOR_ALICE, "sub_id": {"format": "email", "email": "a@example.com"}}

    assert site.event(claims, find_users=lambda identifier: users).status == 503


# --- ending sessions without a receiver -----------------------------------------------------------------


def test_a_sign_out_heard_of_in_another_way(site, audit) -> None:
    named = site.sign_in(session_id=SID)
    other = site.sign_in(session_id="another")

    assert site.guard.end_provider_sessions(ISSUER, session_id=SID, now=NOW) == 1
    assert not site.alive(named) and site.alive(other)

    assert site.guard.end_provider_sessions((ISSUER, "alias"), subject=SUB, now=NOW) == 1
    assert not site.alive(other)
    signals = [entry for entry in audit if entry["event"] == "session.provider_signal"]
    assert [entry["type"] for entry in signals] == ["logout", "logout"]
    assert signals[0]["signal"] is None and signals[0]["issued_at"] == NOW


def test_sessions_of_your_own_users_end_however_they_signed_in(site) -> None:
    sessions = [site.sign_in(subject=None), site.sign_in(issuer="https://other.example.com")]
    # Signed in after the signal was issued, by either clock.
    since = [
        site.sign_in(subject=None, at=NOW + 90),
        site.sign_in(issuer="https://other.example.com", at=NOW + 90),
    ]

    assert (
        site.guard.end_provider_sessions(ISSUER, users=["alice"], issued_at=NOW, now=NOW + 95) == 2
    )

    assert not any(site.alive(session) for session in sessions)
    assert all(site.guard.evaluate(session, ALICE, DESK, now=NOW + 96).ok for session in since)


@pytest.mark.parametrize(
    ("whose", "count", "ended"),
    [
        ({"subject": "staff-at-idp"}, 1, ("staff-7", 1, None)),
        # As with end_all_sessions(): reported, but not in the number.
        ({"users": ["alice"]}, 0, ("alice", 0, 1)),
    ],
)
def test_an_impersonation_ends_with_the_actor_and_with_the_user(
    site, audit, whose, count, ended
) -> None:
    staff = SessionIdentity("staff-7")
    session = site.sign_in(staff, subject="staff-at-idp")
    site.guard.impersonate(session, staff, ALICE, DESK, reason="ticket 4711", now=NOW - 5)
    assert site.alive(session)

    assert site.guard.end_provider_sessions(ISSUER, now=NOW, **whose) == count

    assert not site.alive(session)
    (entry,) = [entry for entry in audit if entry["event"] == "session.ended"]
    assert (entry["uid"], entry["count"], entry.get("impersonations")) == ended


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"subject": ""},
        {"session_id": ""},
        {"subject": 7},
        {"users": ["session-armor:impersonated:x"]},
        {"users": [""]},
        {"subject": SUB, "issued_at": float("nan")},
        {"subject": SUB, "issued_at": -1},
    ],
)
def test_an_order_that_names_nobody_is_refused(site, arguments) -> None:
    with pytest.raises(ValueError):
        site.guard.end_provider_sessions(ISSUER, now=NOW, **arguments)
    for issuer in ("", (), (ISSUER, "")):
        with pytest.raises(ValueError):
            site.guard.end_provider_sessions(issuer, subject=SUB, now=NOW)
    with pytest.raises(TypeError, match="users"):
        site.guard.end_provider_sessions(ISSUER, users="alice", now=NOW)


def test_no_user_can_be_named_like_what_a_signal_leaves_behind(site) -> None:
    site.logout()
    (mark,) = [name for name in site.registry._records if name.startswith("session-armor:")][:1]

    with pytest.raises(ValueError, match="reserved"):
        site.guard.establish({}, SessionIdentity(mark), DESK, now=NOW)
    with pytest.raises(ValueError, match="reserved"):
        site.guard.end_all_sessions(mark, now=NOW)


# --- what a receiver is made of -------------------------------------------------------------------------


async def _coroutine(*arguments: object) -> None:
    """A hook that a receiver, which waits for nothing, would never run."""


class _AsyncCallable:
    async def __call__(self, signal: ProviderSignal) -> None: ...


@pytest.mark.parametrize(
    "options",
    [
        {"issuer": ""},
        {"issuer": None},
        {"audience": ""},
        {"audience": []},
        {"audience": [CLIENT, 7]},
        {"verify": None},
        {"verify": "RS256"},
        {"find_users": "alice"},
        {"on_signal": 7},
        {"verify": _coroutine},
        {"find_users": _coroutine},
        {"on_signal": _coroutine},
        {"on_signal": functools.partial(_coroutine)},
        {"on_signal": _AsyncCallable()},
        {"issuer_aliases": ISSUER},
        {"issuer_aliases": [""]},
        {"leeway": -1},
        {"leeway": 601},
        {"leeway": True},
        {"leeway": 1.5},
        {"sessions": None},
        {"sessions": SessionGuard},
        {"ending_events": SESSION_REVOKED},
        {"ending_events": [""]},
        {"authorization_header": "short"},
        {"authorization_header": b"Bearer 0123456789"},
        {"require_type": "no"},
    ],
)
def test_a_receiver_refuses_options_it_cannot_keep(site, options) -> None:
    arguments = {
        "sessions": site.guard,
        "issuer": ISSUER,
        "audience": CLIENT,
        "verify": site.provider.verify,
        **options,
    }
    sessions = arguments.pop("sessions")

    with pytest.raises(SessionConfigurationError):
        SecurityEvents(sessions, **arguments)
