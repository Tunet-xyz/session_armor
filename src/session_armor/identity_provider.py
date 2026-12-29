"""Sign-outs that an identity provider orders.

A user who signs in through an identity provider has a session there and one
here. When the provider ends its session (the user signed out, left the
company, or the account was taken over) this application does not notice: the
session here lives on until it times out. Three standards let the provider say
so in a signed message, sent from server to server:

* **OpenID Connect Back-Channel Logout 1.0**, :class:`BackChannelLogout`;
* **security events** (Security Event Tokens pushed as RFC 8935 describes,
  with the events of CAEP and RISC), :class:`SecurityEvents`;
* **Global Token Revocation**, which Okta calls Universal Logout,
  :class:`GlobalTokenRevocation`.

Two steps. When a user signs in, say which sign-in the session comes from::

    guard.establish(session, identity, client,
                    provider=ProviderSession.from_id_token(claims))

And serve one of the receivers at the URL you register with the provider::

    logout = BackChannelLogout(
        guard,
        issuer="https://login.example.com",
        audience="my-client-id",
        verify=verify_token,
    )
    response = logout.handle(content_type, body)

``verify(token)`` checks the token's signature with the provider's keys and
returns its claims, or raises. It is the application's: SessionArmor has no
JWT library and opens no connection. Everything else the standards ask a
receiver to check, the receiver checks. The Django, Flask and Starlette
adapters make a view of a receiver.

A sign-out you learn of in another way, such as a webhook or a SAML logout
request, is one call: ``guard.end_provider_sessions(issuer, subject=...)``.

It needs a session registry that can find sessions by provider; both that
come with SessionArmor can.
"""

from __future__ import annotations

import hmac
import inspect
import json
import logging
import math
import re
import time
from base64 import urlsafe_b64decode
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, ClassVar, NamedTuple, NoReturn, Protocol
from urllib.parse import parse_qsl

from ._primitives import require_plain, sanitize_for_log
from .exceptions import SessionArmorError, SessionConfigurationError

__all__ = [
    "ACCOUNT_CREDENTIAL_CHANGE_REQUIRED",
    "ACCOUNT_DISABLED",
    "ACCOUNT_ENABLED",
    "ACCOUNT_PURGED",
    "CREDENTIAL_CHANGE",
    "CREDENTIAL_COMPROMISE",
    "MAX_SIGNAL_BYTES",
    "SESSIONS_REVOKED",
    "SESSION_ENDING_EVENTS",
    "SESSION_REVOKED",
    "TOKENS_REVOKED",
    "VERIFICATION",
    "BackChannelLogout",
    "GlobalTokenRevocation",
    "ProviderSession",
    "ProviderSessionEnded",
    "ProviderSessions",
    "ProviderSignal",
    "ProviderUnavailable",
    "SecurityEvents",
    "SignalError",
    "SignalReceiver",
    "SignalResponse",
]

logger = logging.getLogger("session_armor.session")

#: The longest request body a receiver reads.
MAX_SIGNAL_BYTES = 65_536

_CAEP = "https://schemas.openid.net/secevent/caep/event-type/"
_RISC = "https://schemas.openid.net/secevent/risc/event-type/"
SESSION_REVOKED = _CAEP + "session-revoked"
CREDENTIAL_CHANGE = _CAEP + "credential-change"
SESSIONS_REVOKED = _RISC + "sessions-revoked"
ACCOUNT_DISABLED = _RISC + "account-disabled"
ACCOUNT_ENABLED = _RISC + "account-enabled"
ACCOUNT_PURGED = _RISC + "account-purged"
CREDENTIAL_COMPROMISE = _RISC + "credential-compromise"
ACCOUNT_CREDENTIAL_CHANGE_REQUIRED = _RISC + "account-credential-change-required"
TOKENS_REVOKED = "https://schemas.openid.net/secevent/oauth/event-type/tokens-revoked"
VERIFICATION = "https://schemas.openid.net/secevent/ssf/event-type/verification"

#: The events :class:`SecurityEvents` ends sessions for, unless told otherwise.
#: ``CREDENTIAL_CHANGE`` is not among them: a provider also sends it when a
#: user adds a second factor.
SESSION_ENDING_EVENTS = frozenset(
    {
        SESSION_REVOKED,
        SESSIONS_REVOKED,
        ACCOUNT_DISABLED,
        ACCOUNT_PURGED,
        CREDENTIAL_COMPROMISE,
        TOKENS_REVOKED,
    }
)

_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
_MAX_TEXT = 1_024
_MAX_ALIASES = 20
# A token that authenticates a request is good for minutes, not for a day.
_MAX_BEARER_LIFETIME = 3_600
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_BEARER_RE = re.compile(r"bearer +([^ ]+) *", re.IGNORECASE)

# Google, and drafts of the specification before RFC 9493, name the format in
# "subject_type" and spell it with hyphens.
_FORMATS = {
    "iss-sub": "iss_sub",
    "jwt-id": "jwt_id",
    "phone": "phone_number",
    "phone-number": "phone_number",
    "id-token-claims": "id_token_claims",
}
# What each format of RFC 9493 must have. Others are passed on as they are.
_MEMBERS = {
    "account": ("uri",),
    "did": ("url",),
    "email": ("email",),
    "iss_sub": ("iss", "sub"),
    "jwt_id": ("iss", "jti"),
    "opaque": ("id",),
    "phone_number": ("phone_number",),
    "uri": ("uri",),
}


class ProviderSessionEnded(SessionArmorError):
    """The identity provider ended this sign-in before it was complete.

    ``establish()`` raises it, having stored nothing, when the provider ended
    the user's session after it issued the ID token. It also does when the
    token was issued so long ago, more than the absolute timeout or a day,
    that nobody can tell any more. Treat it as a sign-in that failed.
    """


class ProviderUnavailable(SessionArmorError):
    """Raise it from ``verify`` when the token cannot be judged at the moment,
    for example because the provider's keys could not be fetched. The provider
    is told to try again, where its protocol has a way to say so.

    An error of ``verify`` that a failed connection caused (an ``OSError``) is
    taken for one.
    """


class SignalError(SessionArmorError):
    """The signal is refused. ``code`` is what the provider is told, and
    ``description`` why, in words that repeat nothing of the request.

    ``verify`` and ``on_signal`` may raise it to choose the answer:
    ``SignalError("invalid_state", "...")`` refuses a verification event whose
    ``state`` is not the one you asked for.
    """

    def __init__(self, code: str, description: str) -> None:
        super().__init__(description)
        self.code = code
        self.description = description


def _text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_TEXT:
        raise ValueError(f"{name} must be a non-empty string of at most {_MAX_TEXT} characters.")
    return value


def _moment(value: object) -> float | None:
    """A time in seconds as a token states it, or ``None``."""

    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        result = float(value)
    except OverflowError:
        return None
    return result if math.isfinite(result) and result >= 0 else None


@dataclass(frozen=True, slots=True)
class ProviderSession:
    """The sign-in at an identity provider that a session comes from.

    ``issuer`` and ``subject`` name the user there (the ID token's ``iss`` and
    ``sub``), ``session_id`` the provider's session (``sid``) and
    ``issued_at`` when the provider issued the token (``iat``).
    :meth:`from_id_token` takes them from the claims.

    ``issued_at`` decides whether a later signal is about this sign-in, so it
    is the provider's time, not yours. For a SAML assertion use its
    ``IssueInstant`` and ``SessionIndex``.
    """

    issuer: str
    subject: str
    issued_at: float
    session_id: str | None = None

    def __post_init__(self) -> None:
        _text(self.issuer, "issuer")
        _text(self.subject, "subject")
        issued_at = _moment(self.issued_at)
        if issued_at is None:
            raise ValueError("issued_at must be a finite, non-negative number of seconds.")
        object.__setattr__(self, "issued_at", issued_at)
        if self.session_id is not None:
            _text(self.session_id, "session_id")

    @classmethod
    def from_id_token(cls, claims: Mapping[str, object]) -> ProviderSession:
        """The sign-in described by an ID token that your OpenID Connect
        library has verified.

        Pass the claims it returned, never the contents of a token that nobody
        verified.
        """

        if not isinstance(claims, Mapping):
            raise TypeError("claims must be the verified claims of an ID token.")
        issued_at = _moment(claims.get("iat"))
        if issued_at is None:
            raise ValueError('The claim "iat" must be a number of seconds.')
        session_id = claims.get("sid")
        return cls(
            issuer=_text(claims.get("iss"), 'The claim "iss"'),
            subject=_text(claims.get("sub"), 'The claim "sub"'),
            issued_at=issued_at,
            session_id=None if session_id is None else _text(session_id, 'The claim "sid"'),
        )


@dataclass(frozen=True, slots=True)
class ProviderSignal:
    """A signal that was verified and acted on, as ``on_signal`` receives it.

    ``signal_type`` is ``"backchannel-logout"``,
    ``"global-token-revocation"`` or the last part of a security event's type,
    such as ``"session-revoked"``. ``events`` holds the event payloads by
    their full type. ``subject`` is the subject identifier in the form of
    RFC 9493 and ``session_id`` the provider's session, when the signal names
    them. ``users`` is what ``find_users`` returned, and ``ended`` how many
    sessions ended. ``signal_id`` is the token's ``jti``: a provider may
    deliver a signal more than once.
    """

    signal_type: str
    issuer: str
    signal_id: str
    issued_at: float
    subject: Mapping[str, object] | None = None
    session_id: str | None = None
    users: tuple[Any, ...] = ()
    ended: int = 0
    events: Mapping[str, Mapping[str, object]] = field(default_factory=lambda: MappingProxyType({}))


@dataclass(frozen=True, slots=True)
class SignalResponse:
    """What to answer the provider: a status, a body and headers."""

    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=lambda: {"Cache-Control": "no-store"})


class ProviderSessions(Protocol):
    """What a receiver needs of whatever ends the sessions.

    :class:`~session_armor.SessionGuard` is one, and so is the module
    ``session_armor.adapters.django.sessions``.
    """

    def require_provider_registry(self) -> None:
        """Raise ``SessionConfigurationError`` unless signals can be acted on."""

    def end_provider_sessions(
        self,
        issuer: str | Sequence[str],
        *,
        subject: str | None = None,
        session_id: str | None = None,
        users: Iterable[Any] = (),
        issued_at: float | None = None,
        signal_id: str | None = None,
        signal_type: str = "logout",
        now: float | None = None,
    ) -> int:
        """End the sessions a signal names. Returns how many ended."""

    def provider_signal_seen(
        self,
        issuer: str,
        signal_id: str,
        *,
        remember_until: float | None = None,
        now: float | None = None,
    ) -> bool:
        """Whether the signal was remembered before. With ``remember_until``
        it is from now on."""


#: ``verify(token)``: the claims of a token whose signature is good.
Verifier = Callable[[str], "Mapping[str, object]"]
#: ``find_users(subject_identifier)``: one of your users, several, or ``None``.
FindUsers = Callable[["Mapping[str, object]"], Any]


def _refuse(code: str, description: str) -> NoReturn:
    raise SignalError(code, description)


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a repeated member")
    return found


def _json_object(data: bytes, what: str) -> dict[str, object]:
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, dict):
        _refuse("invalid_request", f"{what} is not a JSON object.")
    return value


def _found(answer: object) -> tuple[Any, ...]:
    """What ``find_users`` returned, as a tuple."""

    if answer is None:
        return ()
    if isinstance(answer, str) or not isinstance(answer, Iterable):
        return (answer,)
    return tuple(answer)


def _connection_failed(error: BaseException | None) -> bool:
    """Whether a failed connection caused the error, whatever the library that
    fetched the keys wrapped it in."""

    for _ in range(10):
        if error is None:
            return False
        if isinstance(error, OSError):
            return True
        error = error.__cause__ or error.__context__
    return False


def _media_type(value: object) -> str:
    return value.partition(";")[0].strip().lower() if isinstance(value, str) else ""


def _header(token: str) -> dict[str, object]:
    """The header of a signed token in compact form. ``verify`` has yet to
    vouch for it: it is part of what the signature covers."""

    if _TOKEN_RE.fullmatch(token) is None:
        _refuse("invalid_request", "The token is not a signed JSON Web Token.")
    encoded = token.partition(".")[0]
    try:
        raw = urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except ValueError:
        _refuse("invalid_request", "The token's header cannot be decoded.")
    return _json_object(raw, "The token's header")


def _identifier(value: object) -> dict[str, object]:
    """A subject identifier in the form of RFC 9493, its members checked."""

    if not isinstance(value, Mapping):
        _refuse("invalid_request", "The subject identifier is not an object.")
    found = {str(name): member for name, member in value.items()}
    older = found.pop("subject_type", None)
    name = found.get("format", older)
    if not isinstance(name, str) or not name or len(name) > _MAX_TEXT:
        _refuse("invalid_request", "The subject identifier has no format.")
    name = _FORMATS.get(name, name)
    if name == "id_token_claims":
        name = "iss_sub" if "sub" in found else "email"
    for member in _MEMBERS.get(name, ()):
        content = found.get(member)
        if not isinstance(content, str) or not content or len(content) > _MAX_TEXT:
            _refuse("invalid_request", f'The subject identifier lacks "{member}".')
    found["format"] = name
    return found


class _Token(NamedTuple):
    """A token whose signature and common claims are good."""

    claims: Mapping[str, object]
    signal_id: str
    issued_at: float
    #: Whether its header names the type that was asked for.
    typed: bool


class _Named(NamedTuple):
    """Whom a signal names: at the provider, and what to ask the application."""

    subject: str | None = None
    session_id: str | None = None
    ask: tuple[Mapping[str, object], ...] = ()


@dataclass(frozen=True, slots=True)
class _Accepted:
    """A verified signal: what it says, before anything is ended."""

    signal_type: str
    token: _Token
    named: _Named
    identifier: Mapping[str, object] | None = None
    events: Mapping[str, Mapping[str, object]] = field(default_factory=lambda: MappingProxyType({}))
    #: Whether the signal ends sessions, or only informs.
    ends: bool = True
    #: When its token is of no use any more, where a token may be used once.
    good_until: float = 0.0


class SignalReceiver:
    """What the three receivers share: whom they trust and how a token is judged.

    ``sessions`` is your :class:`~session_armor.SessionGuard`, or the Django
    adapter's ``sessions`` module. ``issuer`` is the provider's name as its ID
    tokens write it, and ``issuer_aliases`` others it goes by. ``audience`` is
    your name in the tokens of this protocol.

    ``verify(token)`` checks the signature and returns the claims, or raises.
    Pin the algorithms in it: a token must not choose its own.

    ``find_users(subject_identifier)`` returns the users of yours that a
    subject identifier (RFC 9493) names: one, several or ``None``. Return only
    users this provider speaks for: where every customer brings a provider,
    those of that customer, or one could sign out another's.
    ``on_signal(signal)`` is called once the sessions have ended, for whatever
    else is yours to do. If it raises, the provider is told that the signal
    failed and may send it again. ``leeway`` is how far the provider's clock
    may differ from yours.
    """

    _what: ClassVar[str]

    def __init__(
        self,
        sessions: ProviderSessions,
        *,
        issuer: str,
        audience: str | Iterable[str],
        verify: Verifier,
        issuer_aliases: Iterable[str] = (),
        find_users: FindUsers | None = None,
        on_signal: Callable[[ProviderSignal], None] | None = None,
        leeway: int = 60,
    ) -> None:
        for method in (
            "require_provider_registry",
            "end_provider_sessions",
            "provider_signal_seen",
        ):
            if isinstance(sessions, type) or not callable(getattr(sessions, method, None)):
                raise SessionConfigurationError(
                    "sessions must be a SessionGuard, or the Django adapter's sessions module."
                )
        for name, hook in (
            ("verify", verify),
            ("find_users", find_users),
            ("on_signal", on_signal),
        ):
            if not callable(hook) and (hook is not None or name == "verify"):
                raise SessionConfigurationError(f"{name} must be callable.")
            require_plain(name, hook)
        if isinstance(issuer_aliases, str):
            raise SessionConfigurationError("issuer_aliases must be a sequence of names.")
        if isinstance(leeway, bool) or not isinstance(leeway, int) or not 0 <= leeway <= 600:
            raise SessionConfigurationError("leeway must be an integer from 0 to 600 seconds.")
        audiences = (audience,) if isinstance(audience, str) else tuple(audience)
        try:
            self.issuer = _text(issuer, "issuer")
            self._issuers = (
                self.issuer,
                *(_text(alias, "Each issuer alias") for alias in issuer_aliases),
            )
            self._audiences = frozenset(_text(name, "Each audience") for name in audiences)
        except ValueError as error:
            raise SessionConfigurationError(str(error)) from None
        if not self._audiences:
            raise SessionConfigurationError("At least one audience is required.")
        self._sessions = sessions
        self._verify = verify
        self._find_users = find_users
        self._on_signal: Callable[[ProviderSignal], object] | None = on_signal
        self._leeway = leeway
        sessions.require_provider_registry()

    # -- the request ---------------------------------------------------------

    def handle(
        self,
        content_type: str | None,
        body: bytes,
        *,
        authorization: str | None = None,
        now: float | None = None,
    ) -> SignalResponse:
        """Judge one request and act on it. Returns what to answer.

        Pass the ``Content-Type`` and ``Authorization`` headers and the body as
        they arrived. A request is refused, and logged at ``WARNING`` with the
        reason, unless its token is this provider's, for this application and
        in time. It raises nothing: when the sessions could not be ended, that
        is logged at ``ERROR`` and the answer tells the provider that it failed.
        """

        current = time.time() if now is None else now
        try:
            if not isinstance(body, bytes) or len(body) > MAX_SIGNAL_BYTES:
                _refuse("invalid_request", "The request is too large.")
            accepted = self._accept(content_type, body, authorization, current)
            try:
                self._report(self._act(accepted, current))
            except SignalError:
                self._done(accepted, current)
                raise
            self._done(accepted, current)
        except SignalError as error:
            logger.warning("SessionArmor refused %s: %s", self._what, error.description)
            return self._refused(error)
        except ProviderUnavailable:
            logger.error("SessionArmor could not check %s", self._what, exc_info=True)
            return self._unavailable()
        except Exception:
            logger.error(
                "SessionArmor could not act on %s: sessions the provider ended may still be alive",
                self._what,
                exc_info=True,
            )
            return self._failed()
        return self._accepted()

    def _accept(
        self, content_type: str | None, body: bytes, authorization: str | None, now: float
    ) -> _Accepted:
        raise NotImplementedError

    def _refused(self, error: SignalError) -> SignalResponse:
        raise NotImplementedError

    def _accepted(self) -> SignalResponse:
        raise NotImplementedError

    def _failed(self) -> SignalResponse:
        raise NotImplementedError

    def _unavailable(self) -> SignalResponse:
        return SignalResponse(503)

    def _done(self, accepted: _Accepted, now: float) -> None:
        """What is left to do once there is an answer to the signal, unless it
        is that acting on it failed."""

    def _report(self, signal: ProviderSignal) -> None:
        """Tell the application."""

        if self._on_signal is None:
            return
        answer = self._on_signal(signal)
        if inspect.isawaitable(answer):
            # From a function that wraps an async one. What that one was to do
            # has not been done.
            if inspect.iscoroutine(answer):
                answer.close()
            raise TypeError("on_signal must be an ordinary function, not an async one.")

    # -- the token -----------------------------------------------------------

    def _judge(
        self, token: str, expected: str, now: float, *, require_type: bool = False
    ) -> _Token:
        """Check the token's signature and what the token of every signal has.

        ``expected`` is the type (``typ``) such a token has. Unless
        ``require_type`` is set it may also be left out, or say no more than
        ``JWT``. A token that says it is something else never passes.
        """

        header = _header(token)
        algorithm = header.get("alg")
        if not isinstance(algorithm, str) or algorithm.lower() == "none":
            _refuse("invalid_request", "The token is not signed.")
        if "crit" in header:
            _refuse("invalid_request", "The token's header has extensions unknown here.")
        kind = header.get("typ")
        name = kind.lower().removeprefix("application/") if isinstance(kind, str) else kind
        typed = name == expected
        if not typed and (require_type or name not in (None, "jwt")):
            _refuse("invalid_request", f'The token\'s type ("typ") is not {expected}.')
        try:
            claims = self._verify(token)
        except (SignalError, ProviderUnavailable):
            raise
        except Exception as error:
            if _connection_failed(error):
                raise ProviderUnavailable("The provider's keys could not be fetched.") from error
            logger.info("SessionArmor: verify() raised %s", type(error).__name__)
            _refuse("invalid_key", "The token's signature could not be verified.")
        if not isinstance(claims, Mapping):
            _refuse("invalid_key", "The token's signature could not be verified.")
        issuer = claims.get("iss")
        if not isinstance(issuer, str) or issuer not in self._issuers:
            _refuse("invalid_issuer", "The token was issued by someone else.")
        audience = claims.get("aud")
        audiences = (audience,) if isinstance(audience, str) else audience
        if not isinstance(audiences, list | tuple) or not any(
            isinstance(entry, str) and entry in self._audiences for entry in audiences
        ):
            _refuse("invalid_audience", "The token is for another recipient.")
        signal_id = claims.get("jti")
        if not isinstance(signal_id, str) or not signal_id or len(signal_id) > _MAX_TEXT:
            _refuse("invalid_request", 'The token has no identifier ("jti").')
        issued_at = _moment(claims.get("iat"))
        if issued_at is None or issued_at > now + self._leeway:
            _refuse("invalid_request", 'The token has no usable time of issue ("iat").')
        return _Token(claims, signal_id, issued_at, typed)

    def _unexpired(self, claims: Mapping[str, object], now: float) -> float:
        expires_at = _moment(claims.get("exp"))
        if expires_at is None:
            _refuse("invalid_request", 'The token has no usable expiry ("exp").')
        if now >= expires_at + self._leeway:
            _refuse("invalid_request", "The token has expired.")
        return expires_at

    # -- whom the signal names -------------------------------------------------

    def _user(self, identifier: Mapping[str, object]) -> _Named:
        """What the identifier of a user says to look for."""

        if identifier["format"] == "aliases":
            entries = identifier.get("identifiers")
            if not isinstance(entries, list) or not 0 < len(entries) <= _MAX_ALIASES:
                _refuse("invalid_request", 'The subject identifier lacks "identifiers".')
            each = [self._user(_identifier(entry)) for entry in entries]
            return _Named(
                subject=next((named.subject for named in each if named.subject), None),
                ask=tuple(entry for named in each for entry in named.ask),
            )
        return _Named(subject=self._own(identifier), ask=(identifier,))

    def _own(self, identifier: Mapping[str, object]) -> str | None:
        """The identifier's value, if it is this provider's own name for someone."""

        if identifier["format"] == "iss_sub" and identifier["iss"] in self._issuers:
            return str(identifier["sub"])
        return None

    def _act(self, accepted: _Accepted, now: float) -> ProviderSignal:
        named, token = accepted.named, accepted.token
        users: tuple[Any, ...] = ()
        ended = 0
        if accepted.ends:
            if self._find_users is not None:
                users = tuple(
                    dict.fromkeys(
                        user
                        for identifier in named.ask
                        for user in _found(self._find_users(MappingProxyType(dict(identifier))))
                    )
                )
            if named.subject is None and named.session_id is None and not users:
                self._unknown(named)
            else:
                ended = self._sessions.end_provider_sessions(
                    self._issuers,
                    subject=named.subject,
                    session_id=named.session_id,
                    users=users,
                    issued_at=token.issued_at,
                    signal_id=token.signal_id,
                    signal_type=accepted.signal_type,
                    now=now,
                )
        return ProviderSignal(
            signal_type=accepted.signal_type,
            issuer=self.issuer,
            signal_id=token.signal_id,
            issued_at=token.issued_at,
            subject=accepted.identifier,
            session_id=named.session_id,
            users=users,
            ended=ended,
            events=accepted.events,
        )

    def _unknown(self, named: _Named) -> None:
        """Nobody here is known by what the signal names."""

        if self._find_users is None:
            formats = sorted({str(entry["format"]) for entry in named.ask})
            logger.error(
                "SessionArmor ended no session for %s: only find_users could tell whom a "
                "subject of the format %s names, and there is none",
                self._what,
                sanitize_for_log(", ".join(formats)),
            )
            return
        # Everyday where a provider reports on people who never came here, and
        # the thing to know when a set-up does nothing.
        logger.info("SessionArmor: find_users knows nobody %s names", self._what)


class BackChannelLogout(SignalReceiver):
    """OpenID Connect Back-Channel Logout 1.0: the provider ends a user's session.

    ``audience`` is your client identifier. A logout token that names the
    provider's session (``sid``) ends the sessions here that came from it, and
    those of the same user (``sub``) that did not record which session they
    came from. A token that names only the user ends all of that user's
    sessions that came from this provider; with ``find_users``, every session
    of the users it returns, however they signed in.

    A token whose expiry (``exp``) has passed is refused. One that has none is
    not: the first version of the specification did not ask for it. Such a
    token can be delivered again at any time and ends nothing by it but
    sessions from before it was issued.

    The provider is answered 200 when it is done, also when there was no such
    session any more, and 400 when the token is refused or the sessions could
    not be ended.
    """

    _what = "a back-channel logout"

    def _accept(
        self, content_type: str | None, body: bytes, authorization: str | None, now: float
    ) -> _Accepted:
        del authorization
        token = self._judge(_form_value(content_type, body, "logout_token"), "logout+jwt", now)
        claims = token.claims
        # The specification has required an expiry since December 2023, and some
        # providers send none. What keeps such a token from being used again is
        # what keeps every signal: it ends nothing that was signed in since.
        if "exp" in claims:
            self._unexpired(claims, now)
        events = claims.get("events")
        event = events.get(_LOGOUT_EVENT) if isinstance(events, Mapping) else None
        # Other members, and what they hold, are the provider's own.
        if not isinstance(event, Mapping):
            _refuse("invalid_request", "The token is not a logout token.")
        if "nonce" in claims:
            _refuse("invalid_request", 'A logout token has no "nonce".')
        subject, session_id = (_optional_claim(claims, name) for name in ("sub", "sid"))
        if subject is None and session_id is None:
            _refuse("invalid_request", "The token names neither a user nor a session.")
        identifier = (
            None
            if subject is None
            else _identifier({"format": "iss_sub", "iss": self.issuer, "sub": subject})
        )
        return _Accepted(
            signal_type="backchannel-logout",
            token=token,
            named=_Named(
                subject=subject,
                session_id=session_id,
                # One session was named: the user's others are not over.
                ask=() if identifier is None or session_id is not None else (identifier,),
            ),
            identifier=identifier,
            events=MappingProxyType({_LOGOUT_EVENT: event}),
        )

    def _refused(self, error: SignalError) -> SignalResponse:
        return _json_response(
            400, {"error": "invalid_request", "error_description": error.description}
        )

    def _accepted(self) -> SignalResponse:
        return SignalResponse(200)

    def _failed(self) -> SignalResponse:
        # The specification has one status for "invalid" and for "failed".
        return _json_response(
            400, {"error": "server_error", "error_description": "The logout failed."}
        )

    _unavailable = _failed


class SecurityEvents(SignalReceiver):
    """Security Event Tokens a provider pushes (RFC 8935): CAEP and RISC events.

    ``audience`` is the name the provider's stream has for you. An event whose
    type is in ``ending_events`` ends sessions; any other is acknowledged and
    passed to ``on_signal``. Add ``CREDENTIAL_CHANGE`` to sign a user out when
    a password or a second factor changed at the provider.

    A subject that names a session ends the sessions here that came from it. A
    subject that names a user by the provider's own identifier ends that
    user's sessions that came from this provider. Every other subject, such as
    an e-mail address, is for ``find_users`` to resolve: all sessions of the
    users it returns end.

    ``authorization_header`` is the ``Authorization`` header the stream is
    configured to send. A request without it is refused before its token is
    looked at.

    ``require_type=False`` accepts tokens whose header does not say
    ``secevent+jwt``, for a provider that leaves it out. A token like that is
    refused if it has an expiry (``exp``) or a ``sub``: an event has neither.

    The provider is answered 202, and 400 with an error code when the token is
    refused. When the sessions could not be ended the answer is 503, so that
    the provider delivers the event again.
    """

    _what = "a security event"

    def __init__(
        self,
        sessions: ProviderSessions,
        *,
        issuer: str,
        audience: str | Iterable[str],
        verify: Verifier,
        issuer_aliases: Iterable[str] = (),
        find_users: FindUsers | None = None,
        on_signal: Callable[[ProviderSignal], None] | None = None,
        leeway: int = 60,
        ending_events: Iterable[str] = SESSION_ENDING_EVENTS,
        authorization_header: str | None = None,
        require_type: bool = True,
    ) -> None:
        self._ending = frozenset() if isinstance(ending_events, str) else frozenset(ending_events)
        if isinstance(ending_events, str) or not all(
            isinstance(name, str) and name for name in self._ending
        ):
            raise SessionConfigurationError("ending_events must be a set of event types.")
        if authorization_header is not None and (
            not isinstance(authorization_header, str) or len(authorization_header) < 16
        ):
            raise SessionConfigurationError(
                "authorization_header must have at least 16 characters."
            )
        if not isinstance(require_type, bool):
            raise SessionConfigurationError("require_type must be a boolean.")
        self._authorization = authorization_header
        self._require_type = require_type
        super().__init__(
            sessions,
            issuer=issuer,
            audience=audience,
            verify=verify,
            issuer_aliases=issuer_aliases,
            find_users=find_users,
            on_signal=on_signal,
            leeway=leeway,
        )

    def _accept(
        self, content_type: str | None, body: bytes, authorization: str | None, now: float
    ) -> _Accepted:
        if self._authorization is not None and not hmac.compare_digest(
            self._authorization.encode("utf-8", "surrogatepass"),
            (authorization or "").encode("utf-8", "surrogatepass"),
        ):
            _refuse("authentication_failed", "The Authorization header is not the agreed one.")
        if _media_type(content_type) != "application/secevent+jwt":
            _refuse("invalid_request", "The request is not of the type application/secevent+jwt.")
        try:
            encoded = body.decode("ascii").strip()
        except ValueError:
            _refuse("invalid_request", "The token is not a signed JSON Web Token.")
        token = self._judge(encoded, "secevent+jwt", now, require_type=self._require_type)
        if not token.typed and not token.claims.keys().isdisjoint(("sub", "exp")):
            _refuse("invalid_request", "The token is not a security event.")
        events = token.claims.get("events")
        if (
            not isinstance(events, Mapping)
            or not events
            or not all(
                isinstance(name, str) and isinstance(payload, Mapping)
                for name, payload in events.items()
            )
        ):
            _refuse("invalid_request", "The token holds no event.")
        # More than one member is allowed only as several names of one event.
        ending = [name for name in events if name in self._ending]
        kind = (ending or list(events))[0]
        subject = token.claims.get("sub_id")
        if subject is None:
            # Where Okta, Google and drafts of the specification put it.
            subject = next(
                (events[name]["subject"] for name in events if "subject" in events[name]), None
            )
        identifier = None if subject is None else _identifier(subject)
        named = _Named()
        if ending:
            if identifier is None:
                _refuse("invalid_request", "The event names no subject.")
            named = self._whom(identifier, SESSION_REVOKED in ending)
        return _Accepted(
            signal_type=kind.rstrip("/").rpartition("/")[2][:64] or "event",
            token=token,
            named=named,
            identifier=identifier,
            events=MappingProxyType(dict(events)),
            ends=bool(ending),
        )

    def _whom(self, identifier: Mapping[str, object], session_revoked: bool) -> _Named:
        if identifier["format"] == "opaque" and session_revoked:
            # A bare name for what was revoked: the session.
            return _Named(session_id=str(identifier["id"]))
        if identifier["format"] != "complex":
            return self._user(identifier)
        # Members that narrow the subject further (a device, a tenant) are not
        # known here: ending more than was named is the safe side.
        user, session = identifier.get("user"), identifier.get("session")
        named = _Named(ask=(identifier,)) if user is None else self._user(_identifier(user))
        if session is not None:
            found = _identifier(session)
            session_id = str(found["id"]) if found["format"] == "opaque" else self._own(found)
            if session_id is not None:
                return _Named(subject=named.subject, session_id=session_id)
        return named

    def _own(self, identifier: Mapping[str, object]) -> str | None:
        # In an event of this provider, a bare name is one of its own.
        if identifier["format"] == "opaque":
            return str(identifier["id"])
        return super()._own(identifier)

    def _refused(self, error: SignalError) -> SignalResponse:
        return _json_response(
            400,
            {"err": error.code, "description": error.description},
            {"Content-Language": "en"},
        )

    def _accepted(self) -> SignalResponse:
        return SignalResponse(202)

    def _failed(self) -> SignalResponse:
        return SignalResponse(503)


class GlobalTokenRevocation(SignalReceiver):
    """Global Token Revocation: the provider ends everything a user has here.

    What Okta calls Universal Logout, as
    draft-parecki-oauth-global-token-revocation-06 describes it. ``audience``
    is the URL of this endpoint, exactly as the provider calls it. The request
    names the user, by default with an e-mail address, so ``find_users`` is
    needed for all but the provider's own identifier: all sessions of the
    users it returns end. Revoke their refresh tokens in ``on_signal``.

    The provider is answered 204; 401 when the request is not authenticated,
    400 when it is malformed or names the user in a way nobody here
    understands, 404 when there is no such user and 422 when the sessions
    could not be ended. The token that authenticates a request works once,
    whatever the answer was, unless it was that the sessions could not be
    ended: the provider may then send the request again.
    """

    _what = "a global token revocation"

    def _accept(
        self, content_type: str | None, body: bytes, authorization: str | None, now: float
    ) -> _Accepted:
        try:
            token = self._judge(_bearer(authorization), "global-token-revocation+jwt", now)
            expires_at = self._unexpired(token.claims, now)
            if expires_at > now + _MAX_BEARER_LIFETIME + self._leeway:
                _refuse("invalid_request", "The token is valid for too long.")
            starts_at = _moment(token.claims.get("nbf", 0))
            if starts_at is None or starts_at > now + self._leeway:
                _refuse("invalid_request", "The token is not valid yet.")
        except SignalError as error:
            # The token is what authenticates the request: whatever is wrong
            # with it, the request is not authenticated.
            raise SignalError("unauthorized", error.description) from error
        # Its signature does not cover the body, so whoever got hold of it
        # could name another user with it.
        if self._sessions.provider_signal_seen(self.issuer, token.signal_id, now=now):
            _refuse("unauthorized", "The token was used before.")
        good_until = expires_at + self._leeway
        try:
            identifier, named = self._requested(content_type, body)
        except SignalError:
            self._spend(token, good_until, now)
            raise
        return _Accepted(
            signal_type="global-token-revocation",
            token=token,
            named=named,
            identifier=identifier,
            good_until=good_until,
        )

    def _requested(
        self, content_type: str | None, body: bytes
    ) -> tuple[Mapping[str, object], _Named]:
        """Whom the request names, in the request's words and in ours."""

        if _media_type(content_type) != "application/json":
            _refuse("invalid_request", "The request is not of the type application/json.")
        identifier = _identifier(_json_object(body, "The request").get("sub_id"))
        named = self._user(identifier)
        if identifier["format"] == "complex" or (
            named.subject is None and self._find_users is None
        ):
            _refuse("invalid_request", "The subject identifier is of an unsupported format.")
        return identifier, named

    def _unknown(self, named: _Named) -> None:
        _refuse("not_found", "There is no such user.")

    def _done(self, accepted: _Accepted, now: float) -> None:
        self._spend(accepted.token, accepted.good_until, now)

    def _spend(self, token: _Token, good_until: float, now: float) -> None:
        self._sessions.provider_signal_seen(
            self.issuer, token.signal_id, remember_until=good_until, now=now
        )

    def _refused(self, error: SignalError) -> SignalResponse:
        status = {"unauthorized": 401, "forbidden": 403, "not_found": 404}.get(error.code, 400)
        return _json_response(
            status,
            {"error": error.code, "error_description": error.description},
            {"WWW-Authenticate": "Bearer"} if status == 401 else None,
        )

    def _accepted(self) -> SignalResponse:
        return SignalResponse(204)

    def _failed(self) -> SignalResponse:
        return SignalResponse(422)


#: What an adapter's view takes: one receiver, or a function that picks one
#: for each request and returns ``None`` when there is none.
ReceiverOrChooser = SignalReceiver | Callable[..., Any]


def _check_receiver(receiver: object) -> None:
    if isinstance(receiver, type) or not (
        isinstance(receiver, SignalReceiver) or callable(receiver)
    ):
        raise SessionConfigurationError(
            "The view needs a receiver, such as BackChannelLogout(...), or a function that "
            "returns one."
        )


def _view_name(receiver: object) -> str:
    """A name for the view of a receiver: ``back_channel_logout``."""

    if not isinstance(receiver, SignalReceiver):
        return str(getattr(receiver, "__name__", "provider_signal"))
    return re.sub(r"(?<!^)(?=[A-Z])", "_", type(receiver).__name__).lower()


def _json_response(
    status: int, content: Mapping[str, str], headers: Mapping[str, str] | None = None
) -> SignalResponse:
    return SignalResponse(
        status,
        json.dumps(content).encode("ascii"),
        {"Cache-Control": "no-store", "Content-Type": "application/json", **(headers or {})},
    )


def _optional_claim(claims: Mapping[str, object], name: str) -> str | None:
    if name not in claims:
        return None
    value = claims[name]
    if not isinstance(value, str) or not value or len(value) > _MAX_TEXT:
        _refuse("invalid_request", f'The token\'s "{name}" is not usable.')
    return value


def _form_value(content_type: str | None, body: bytes, name: str) -> str:
    """The one value of a form field. A field sent twice has none."""

    if _media_type(content_type) != "application/x-www-form-urlencoded":
        _refuse("invalid_request", "The request is not a form.")
    try:
        fields = parse_qsl(
            body.decode("ascii"), keep_blank_values=True, max_num_fields=50, errors="strict"
        )
    except ValueError:
        _refuse("invalid_request", "The form cannot be read.")
    values = [value for field_name, value in fields if field_name == name]
    if len(values) != 1:
        _refuse("invalid_request", f'The form does not hold one "{name}".')
    return values[0]


def _bearer(authorization: str | None) -> str:
    found = _BEARER_RE.fullmatch(authorization) if isinstance(authorization, str) else None
    if found is None:
        _refuse("invalid_request", "The request has no bearer token.")
    return found.group(1)
