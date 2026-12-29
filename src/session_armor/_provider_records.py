"""Which session came from which sign-in at an identity provider.

The record of a session that came from one carries two digests: of the
provider and the user there, and of the provider and its session. They are not
keyed. A signal that names a user or a session must find every record, also
while servers with different state keys run side by side, and the record holds
the user's own subject beside them.

A signal ends the sessions of sign-ins from before it. The provider's times
are compared with each other, not with this server's clock: when the ID token
was issued and when the signal was. A signal that is delivered late, twice, or
again by someone who recorded it therefore ends nothing signed in since.

A sign-in can be under way when a signal arrives: the ID token is issued, the
session not yet stored. So a signal leaves a mark first and looks for sessions
second, and a sign-in stores its record first and looks for marks second.
Whichever comes last sees the other.

A mark is not kept for ever, and an ID token may be good for longer: some
providers issue them for ten hours. A sign-in is therefore refused once its
token is older than a mark can be. An ID token from before a signal is never
good for a session after it.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from ._primitives import _frame, _stored_timestamp
from .exceptions import SessionConfigurationError
from .identity_provider import ProviderSession, ProviderSessionEnded
from .registry import (
    RESERVED_SUBJECT_PREFIX,
    ProviderKeys,
    ProviderSessionRegistry,
    SessionLedger,
    SessionLimitExceeded,
    SessionRecord,
    reserved_subject,
)

logger = logging.getLogger("session_armor.session")

#: The longest a sign-in may take, in seconds, from the ID token to the session
#: with a sign-up form or a second factor in between. It is also how long marks
#: are kept. The absolute timeout, when that is shorter.
LONGEST_SIGN_IN = 86_400
#: A provider's servers do not share one clock. A sign-in this many seconds
#: after a signal still counts as one from before it.
TOLERANCE = 5.0
#: How far a provider's clock may be ahead of this server's, in seconds. A time
#: further ahead is no time in seconds: often one in milliseconds.
AHEAD = 600

#: The reason in the ``session.ended`` audit event.
ENDED_REASON = "identity_provider"

MARK_SUBJECT_PREFIX = RESERVED_SUBJECT_PREFIX + "provider-ended:"
SIGNAL_SUBJECT_PREFIX = RESERVED_SUBJECT_PREFIX + "provider-signal:"
MARK_LABEL = "sign-ins an identity provider ended"
SIGNAL_LABEL = "signal of an identity provider"

_MAX_TEXT = 1_024


def _digest(purpose: str, *values: str) -> str:
    return hashlib.sha256(_frame((f"session-armor:{purpose}:v1", *values))).hexdigest()


def _subject_key(issuer: str, subject: str) -> str:
    return _digest("provider-subject", issuer, subject)


def _session_key(issuer: str, session_id: str) -> str:
    return _digest("provider-session", issuer, session_id)


def _sessionless_key(subject_key: str) -> str:
    """What stands for the sign-ins of a user that do not name their session."""

    return _digest("provider-sessionless", subject_key)


def _user_key(user: str) -> str:
    """What stands for one of the application's own users."""

    return _digest("provider-user", user)


def provider_keys(provider: ProviderSession) -> ProviderKeys:
    """What the record of a session from this sign-in carries."""

    if not isinstance(provider, ProviderSession):
        raise TypeError("provider must be a ProviderSession.")
    return ProviderKeys(
        subject=_subject_key(provider.issuer, provider.subject),
        issued_at=provider.issued_at,
        session=(
            None
            if provider.session_id is None
            else _session_key(provider.issuer, provider.session_id)
        ),
    )


def refusal_reason(error: BaseException) -> str | None:
    """Why a sign-in got no session, as the ``session.refused`` audit event
    says it, or ``None`` when that was a fault and nobody decided it."""

    if isinstance(error, SessionLimitExceeded):
        return "session_limit"
    return ENDED_REASON if isinstance(error, ProviderSessionEnded) else None


def _text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value or len(value) > _MAX_TEXT:
        raise ValueError(f"{name} must be a non-empty string of at most {_MAX_TEXT} characters.")


@dataclass(frozen=True, slots=True)
class Order:
    """Whose sessions a provider ended, and when it said so.

    ``issuers`` are the names the provider goes by, ``subject`` and
    ``session_id`` name the user and the session there, and ``users`` are
    subjects of the application's own users.
    """

    issuers: tuple[str, ...]
    issued_at: float
    subject: str | None = None
    session_id: str | None = None
    users: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.issuers:
            raise ValueError("The provider needs a name.")
        for issuer in self.issuers:
            _text(issuer, "issuer")
        for name in ("subject", "session_id"):
            if getattr(self, name) is not None:
                _text(getattr(self, name), name)
        issued_at = _stored_timestamp(self.issued_at)
        if issued_at is None:
            raise ValueError("issued_at must be a finite, non-negative number of seconds.")
        object.__setattr__(self, "issued_at", issued_at)
        for user in self.users:
            if not isinstance(user, str) or not user or reserved_subject(user):
                raise ValueError("users must hold the subjects of your users.")
        if self.subject is None and self.session_id is None and not self.users:
            raise ValueError("Name the user or the session at the provider, or users of your own.")

    @property
    def until(self) -> float:
        """The last moment, on the provider's clock, a sign-in counts as earlier."""

        return self.issued_at + TOLERANCE


def _refuse_future(issued_at: float, now: float) -> None:
    if issued_at > now + AHEAD:
        raise ValueError(
            "issued_at lies in the future. It is the provider's time, in seconds since 1970."
        )


def order(
    issuer: str | Sequence[str],
    *,
    subject: str | None,
    session_id: str | None,
    users: Iterable[str],
    issued_at: float | None,
    now: float,
) -> Order:
    """The order an adapter was given. Without ``issued_at`` it is from now."""

    if isinstance(users, str):
        raise TypeError("users must be a sequence of subjects, not a string.")
    found = Order(
        issuers=(issuer,) if isinstance(issuer, str) else tuple(issuer),
        issued_at=now if issued_at is None else issued_at,
        subject=subject,
        session_id=session_id,
        users=tuple(dict.fromkeys(users)),
    )
    # It would refuse the user's sign-ins until then.
    _refuse_future(found.issued_at, now)
    return found


def _names_session(record: SessionRecord) -> bool:
    """Whether a record says which session at the provider it came from."""

    return record.provider is not None and record.provider.session is not None


class ProviderBook:
    """The sign-ins and signals of identity providers, in one registry."""

    def __init__(self, ledger: SessionLedger) -> None:
        if not isinstance(ledger.registry, ProviderSessionRegistry):
            raise SessionConfigurationError(
                "This session registry cannot find sessions by identity provider: "
                "it has no provider_records()."
            )
        self._ledger = ledger
        self._registry: ProviderSessionRegistry = ledger.registry
        self._longest_sign_in = min(ledger.absolute_timeout, LONGEST_SIGN_IN)

    # -- a sign-in ----------------------------------------------------------

    def admit(self, keys: ProviderKeys, now: float) -> None:
        """Refuse a sign-in whose time leaves nothing to go by.

        Call it for a new sign-in before its session is stored, not for a
        session that is established again: that one was here all the time, and
        a signal would have ended it. Raises :class:`ProviderSessionEnded` when
        the ID token was issued so long ago that a signal since then may be
        forgotten, and ``ValueError`` for a time in the future, after which no
        signal would reach the session.
        """

        _refuse_future(keys.issued_at, now)
        if now - keys.issued_at > self._longest_sign_in:
            raise ProviderSessionEnded(
                "The identity provider issued this sign-in too long ago to know whether it "
                "has ended it since."
            )

    def confirm(self, record: SessionRecord, ended_later: Callable[[SessionRecord], None]) -> None:
        """Refuse a sign-in that the provider ended after it issued the ID token.

        Call it once the session's record is stored. Raises
        :class:`ProviderSessionEnded`, the record removed again. In a
        transaction a signal cannot see the record yet, nor this its mark, so
        the marks are read once more after the commit; ``ended_later``
        receives the record if the session ended then.
        """

        try:
            marked = self._marked(record)
            if not marked:

                def look_again() -> None:
                    if self._marked(record) and self._remove(record):
                        ended_later(record)

                self._after_commit(look_again)
        except BaseException:
            self._remove(record)
            raise
        if marked:
            self._remove(record)
            raise ProviderSessionEnded(
                "The identity provider ended this sign-in before it was complete."
            )

    def _remove(self, record: SessionRecord) -> bool:
        return self._ledger.end(record.subject, record.session_identifier)

    def _marked(self, record: SessionRecord) -> bool:
        provider = record.provider
        if provider is None:
            return False
        keys = (
            provider.subject,
            provider.session or _sessionless_key(provider.subject),
            _user_key(record.subject),
        )
        return any(
            provider.issued_at <= mark.established_at
            for key in keys
            for mark in self._ledger.records(MARK_SUBJECT_PREFIX + key)
        )

    # -- a signal -----------------------------------------------------------

    def end(
        self,
        order: Order,
        now: float,
        *,
        end_user: Callable[[str, Callable[[SessionRecord], bool]], int],
        report: Callable[[str, list[str]], None],
    ) -> int:
        """End the sessions an order names. Returns how many ended.

        With a session, those that came from it, and those of the user that
        do not say which session they came from: nobody can tell that they
        are not the one. With a user alone, all that came from that user of
        the provider. ``end_user(user, only)`` ends every session of one of
        the application's own users that ``only`` returns true for.
        ``report`` receives, for each subject, the identifiers of the first
        two kinds that ended.
        """

        subject, session = order.subject, order.session_id
        subjects = [] if subject is None else [_subject_key(n, subject) for n in order.issuers]
        sessions = [] if session is None else [_session_key(n, session) for n in order.issuers]
        marks = [_user_key(user) for user in order.users]
        marks += sessions
        marks += [_sessionless_key(key) for key in subjects] if sessions else subjects
        for key in marks:
            self._mark(key, order.until, now)

        def named() -> list[SessionRecord]:
            found = [record for key in sessions for record in self._records(key)]
            for key in subjects:
                found += [
                    record
                    for record in self._records(key)
                    if not sessions or not _names_session(record)
                ]
            return [record for record in found if self._earlier(record, order)]

        def act() -> int:
            ended: dict[str, list[str]] = {}
            try:
                count = self._ledger.end_found(
                    named,
                    lambda record: ended.setdefault(record.subject, []).append(
                        record.session_identifier
                    ),
                )
            finally:
                # Also when the registry fails part of the way: these did end.
                for owner, identifiers in ended.items():
                    report(owner, identifiers)
            return count + sum(
                end_user(user, lambda record: self._earlier(record, order)) for user in order.users
            )

        count = act()
        self._after_commit(act)
        return count

    def _earlier(self, record: SessionRecord, order: Order) -> bool:
        """Whether a session is one of a sign-in from before the order."""

        if record.provider is not None:
            return record.provider.issued_at <= order.until
        # Signed in without the provider, or by nobody told: only this
        # server's own clock says when.
        return record.established_at <= order.until + self._ledger.clock_skew

    def _records(self, key: str) -> list[SessionRecord]:
        records = list(self._registry.provider_records(key))
        if not all(
            isinstance(record, SessionRecord)
            and record.provider is not None
            and key in (record.provider.subject, record.provider.session)
            for record in records
        ):
            raise TypeError("The session registry returned invalid records.")
        return records

    def _mark(self, key: str, until: float, now: float) -> None:
        self._ledger.attach(
            SessionRecord(
                subject=MARK_SUBJECT_PREFIX + key,
                session_identifier=_digest("provider-mark", key, repr(until)),
                # What it covers: the sign-ins up to this moment.
                established_at=until,
                last_seen_at=max(now, until) + self._longest_sign_in,
                client_label=MARK_LABEL,
            ),
            now,
        )

    # -- a token that may be used once ---------------------------------------

    def seen(self, issuer: str, signal_id: str) -> bool:
        """Whether :meth:`remember` was called for this signal."""

        key = _digest("provider-signal", issuer, signal_id)
        return self._registry.get(SIGNAL_SUBJECT_PREFIX + key, key) is not None

    def remember(self, issuer: str, signal_id: str, until: float, now: float) -> None:
        """Remember the signal at least until ``until``, when its token expires."""

        key = _digest("provider-signal", issuer, signal_id)
        # Both times, or a job that removes old records could take it earlier.
        last = max(now, until)
        self._ledger.add(
            SessionRecord(
                subject=SIGNAL_SUBJECT_PREFIX + key,
                session_identifier=key,
                established_at=last,
                last_seen_at=last,
                client_label=SIGNAL_LABEL,
            ),
            now,
        )

    # -- transactions --------------------------------------------------------

    def _after_commit(self, act: Callable[[], object]) -> None:
        """Do ``act`` again once the open transaction, if any, has committed."""

        after_commit = getattr(self._registry, "after_commit", None)
        if not callable(after_commit):
            return

        def again() -> None:
            # The transaction has committed: nothing raised here can undo it.
            try:
                act()
            except Exception:
                logger.critical(
                    "SessionArmor could not look again, after a transaction committed, for "
                    "sessions an identity provider ended; one may still be alive",
                    exc_info=True,
                )

        after_commit(again)
