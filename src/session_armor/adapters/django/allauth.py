"""Authentication methods from django-allauth, with no application code.

django-allauth keeps, in the session, a record of each authentication step a
user completed: a password, a code sent by e-mail or SMS, a social login, a
second factor. This module passes those steps to SessionArmor, so that
``require_trusted_session(authentication_methods=...)`` and AccessGate's
``SessionAssurancePolicy(required_authentication_methods=...)`` work with
allauth's own login, two-factor and re-authentication views.

Use :class:`AllauthSessionSecurityMiddleware` in ``MIDDLEWARE`` in place of
``SessionSecurityMiddleware``, and call :func:`connect` once, in
``AppConfig.ready()``::

    from session_armor.adapters.django import allauth as session_armor_allauth

    session_armor_allauth.connect()

A login is then recorded with the methods allauth saw, and a later
re-authentication is recorded when it happens. With a session registry, a
login through an OpenID Connect provider is recorded with the provider's
session too, so that the provider can end it
(``session_armor.identity_provider``).

SessionArmor takes allauth's word for what was verified. The names it records
are in :data:`METHOD_NAMES`. A code sent to a mailbox or a phone is recorded
as ``code``, never as ``otp``: it is not what a rule that asks for a one-time
code from an authenticator means.
"""

from __future__ import annotations

import inspect
import logging
import time
from collections.abc import Iterable, Mapping, Sequence
from functools import partial
from typing import Any

from django.contrib.auth.signals import user_logged_in
from django.http.response import HttpResponseBase

from ...exceptions import SessionConfigurationError
from ...identity_provider import ProviderSession, ProviderSessionEnded
from .session import SessionSecurityMiddleware

__all__ = [
    "CREDENTIAL_CHANGES",
    "METHOD_NAMES",
    "PASSWORD_CHANGES",
    "AllauthAuthenticationMethods",
    "AllauthSessionSecurityMiddleware",
    "authentication_methods",
    "connect",
    "provider_session",
]

logger = logging.getLogger("session_armor.session")

#: The method SessionArmor records for each allauth authentication step. A
#: second factor (allauth's ``mfa``) is looked up as ``mfa:<type>``. A step
#: that is not listed, or is mapped to ``None``, is not recorded.
# The "nosec" lines hold method names, which a linter reads as credentials.
METHOD_NAMES: Mapping[str, str | None] = {
    "password": "pwd",  # nosec B105
    # A code sent by e-mail or SMS: possession of a mailbox or a phone number.
    "code": "code",
    "socialaccount": "social",
    "mfa:totp": "otp",
    "mfa:webauthn": "webauthn",
    "mfa:recovery_codes": "recovery_code",
    # A password reset proves control of the mailbox, not knowledge of a password.
    "password_reset": None,  # nosec B105
}

_MAX_RECORDS = 64


def _records(request: Any, user: Any) -> list[Any]:
    # The middleware comes first. A served request has loaded it already, and
    # in django-allauth 65.19 the records cannot be imported before it: the
    # two modules import each other.
    import allauth.account.middleware  # noqa: F401
    from allauth.account.authentication import get_authentication_records

    try:
        takes_user = len(inspect.signature(get_authentication_records).parameters) >= 2
    except (TypeError, ValueError):
        takes_user = False
    if not takes_user:
        # A release whose records are not tied to a user: after a cancelled or
        # abandoned login they can be another account's. Nothing is read.
        logger.warning(
            "SessionArmor read no authentication methods: this django-allauth release "
            "does not tie its authentication records to a user. Upgrade django-allauth."
        )
        return []
    records = get_authentication_records(request, user)
    return records if isinstance(records, list) else []


def _name(method: object, kind: object, names: Mapping[str, str | None]) -> str | None:
    if not isinstance(method, str):
        return None
    if method == "mfa":
        return names.get(f"mfa:{kind}") if isinstance(kind, str) else None
    return names.get(method)


def authentication_methods(
    request: Any,
    user: Any,
    *,
    max_age: float,
    names: Mapping[str, str | None] = METHOD_NAMES,
    now: float | None = None,
) -> tuple[str, ...]:
    """The methods allauth recorded for ``user`` in the last ``max_age`` seconds.

    Reads allauth's own record in ``request.session`` and returns SessionArmor
    method names, sorted and without repeats. A step older than ``max_age``, a
    step dated in the future, and one that is not in ``names`` are left out.
    """

    current = time.time() if now is None else now
    found: set[str] = set()
    for record in _records(request, user)[-_MAX_RECORDS:]:
        if not isinstance(record, dict):
            continue
        at = record.get("at")
        if isinstance(at, bool) or not isinstance(at, int | float):
            continue
        if not 0 <= current - at <= max_age:
            continue
        name = _name(record.get("method"), record.get("type"), names)
        if name is not None:
            found.add(name)
    return tuple(sorted(found))


def provider_session(sociallogin: Any) -> ProviderSession | None:
    """The sign-in at the identity provider behind an allauth ``SocialLogin``.

    Read from the claims of the ID token that allauth decoded for this login.
    ``None`` for a login without one (OAuth 2.0 only, such as GitHub), and
    where allauth kept only the answer of the provider's userinfo endpoint.
    """

    data = getattr(getattr(sociallogin, "account", None), "extra_data", None)
    if not isinstance(data, Mapping):
        return None
    # allauth keeps the claims under "id_token", or, for some providers
    # (Google, Apple), as the account's data itself.
    claims = data.get("id_token")
    if not isinstance(claims, Mapping):
        claims = data
    try:
        return ProviderSession.from_id_token(claims)
    except ValueError:
        return None


class AllauthAuthenticationMethods:
    """Mixin for ``SessionSecurityMiddleware``: authentication methods from allauth.

    ``allauth_login_window`` is how far back a step may lie and still count as
    part of the login being established. It defaults to allauth's
    ``ACCOUNT_LOGIN_TIMEOUT`` (15 minutes), the longest a login may take to go
    through its stages. Every step in the window is recorded with the time of
    the login, so a method can read as up to that much more recent than it
    was: lower the window, or the timeout, where ``max_authentication_age``
    is short.

    ``allauth_method_names`` replaces :data:`METHOD_NAMES`.
    """

    allauth_login_window: float | None = None
    allauth_method_names: Mapping[str, str | None] = METHOD_NAMES

    def get_authentication_methods(self, request: Any, user: Any) -> Sequence[str]:
        window = self.allauth_login_window
        if window is None:
            from allauth.account import app_settings

            window = float(app_settings.LOGIN_TIMEOUT)
        return authentication_methods(
            request, user, max_age=window, names=self.allauth_method_names
        )

    @classmethod
    def record_allauth_step(
        cls,
        sender: Any = None,
        *,
        request: Any = None,
        user: Any = None,
        method: Any = None,
        **extra: Any,
    ) -> None:
        """Receiver for allauth's ``authentication_step_completed`` signal.

        A step completed in a session SessionArmor has verified for this user
        (a re-authentication) is recorded at once, and the session key is
        cycled. A step of a login still in progress is not: the session is
        not verified yet, and establishing it records the login's steps. A
        step that cannot be recorded is logged and never fails allauth's view.
        """

        del sender
        name = _name(method, extra.get("type"), cls.allauth_method_names)
        assurance = getattr(request, "session_assurance", None)
        if name is None or request is None or user is None:
            return
        if not getattr(assurance, "trusted", False):
            return
        if getattr(request, "user", None) != user:
            return
        try:
            middleware: Any = cls(lambda _request: HttpResponseBase())  # type: ignore[call-arg]
            middleware.record_authentication(request, [name], user)
        except Exception:
            # The record adds no request path, header or claim value of its own.
            logger.warning("SessionArmor could not record an allauth authentication step")


    @classmethod
    def record_allauth_provider(
        cls,
        sender: Any = None,
        *,
        request: Any = None,
        user: Any = None,
        sociallogin: Any = None,
        **extra: Any,
    ) -> None:
        """Receiver for allauth's ``user_logged_in`` signal.

        Records which sign-in at an identity provider a social login came
        from. Without a session registry that can look sessions up by it, it
        does nothing. A login the provider has ended in the meantime is left
        unestablished, so its next request is refused; so is one that cannot
        be recorded. It never fails allauth's view.
        """

        del sender, extra
        provider = provider_session(sociallogin)
        if provider is None or request is None or user is None:
            return
        middleware: Any = cls(lambda _request: HttpResponseBase())  # type: ignore[call-arg]
        try:
            middleware.require_provider_registry()
        except SessionConfigurationError:
            return
        try:
            middleware.establish(request, user, provider=provider)
        except ProviderSessionEnded:
            logger.warning(
                "SessionArmor left a social login unestablished: the identity provider "
                "ended it before it was complete"
            )
        except Exception:
            logger.warning(
                "SessionArmor could not record the identity provider of a social login",
                exc_info=True,
            )


class AllauthSessionSecurityMiddleware(AllauthAuthenticationMethods, SessionSecurityMiddleware):
    """``SessionSecurityMiddleware`` that records the methods allauth verified."""


#: The credential changes allauth announces, by the name the audit event carries.
CREDENTIAL_CHANGES = (
    "password_changed",
    "password_set",
    "password_reset",
    "mfa_added",
    "mfa_removed",
    "mfa_reset",
)
PASSWORD_CHANGES = CREDENTIAL_CHANGES[:3]


def connect(
    middleware: type[Any] = AllauthSessionSecurityMiddleware,
    *,
    end_other_sessions_on: Iterable[str] = PASSWORD_CHANGES,
) -> None:
    """Connect ``middleware`` to Django's and allauth's signals. Call it once.

    Every login is then established with the methods allauth recorded
    (``establish_on_login``), and every re-authentication is recorded when it
    happens. ``middleware`` is your subclass, if you have one. The second
    needs allauth's ``authentication_step_completed`` signal, which older
    releases do not have: without it a warning is logged, logins are still
    recorded and re-authentications are not.

    With a session registry, the user's other sessions are ended when allauth
    announces one of ``end_other_sessions_on``: by default a password that
    was changed, set or reset. Add ``"mfa_added"``, ``"mfa_removed"`` or
    ``"mfa_reset"`` (recovery codes regenerated) to do the same for second
    factors, which needs ``allauth.mfa``; pass ``()`` to end none. The session
    that made the change is kept.

    With a registry, a login through an OpenID Connect provider is also
    recorded with the provider's session, for the receivers in
    ``session_armor.identity_provider``.
    """

    changes = tuple(end_other_sessions_on)
    unknown = [name for name in changes if name not in CREDENTIAL_CHANGES]
    if unknown or isinstance(end_other_sessions_on, str):
        raise ValueError(
            "end_other_sessions_on takes names from "
            f"{', '.join(CREDENTIAL_CHANGES)}; got {end_other_sessions_on!r}."
        )

    if not (
        isinstance(middleware, type)
        and issubclass(middleware, AllauthAuthenticationMethods)
        and issubclass(middleware, SessionSecurityMiddleware)
    ):
        raise TypeError(
            "connect() needs a SessionSecurityMiddleware subclass with "
            "AllauthAuthenticationMethods."
        )
    user_logged_in.connect(
        middleware.establish_on_login, dispatch_uid="session_armor.allauth.establish"
    )
    from allauth.account import signals

    signals.user_logged_in.connect(
        middleware.record_allauth_provider, dispatch_uid="session_armor.allauth.provider"
    )
    for name in changes:
        if name.startswith("mfa_"):
            try:
                from allauth.mfa import signals as mfa_signals
            except Exception as error:
                raise ValueError(
                    f"{name!r} needs allauth.mfa, with its requirements, in INSTALLED_APPS."
                ) from error
            signal = getattr(mfa_signals, "authenticator_" + name.removeprefix("mfa_"), None)
        else:
            signal = getattr(signals, name, None)
        if signal is None:
            raise ValueError(f"This django-allauth release has no signal for {name!r}.")
        signal.connect(
            partial(middleware.end_sessions_on_credential_change, credential=name),
            weak=False,
            dispatch_uid=f"session_armor.allauth.credential.{name}",
        )
    step_completed = getattr(signals, "authentication_step_completed", None)
    if step_completed is None:
        logger.warning(
            "This django-allauth release has no authentication_step_completed signal: "
            "SessionArmor records the methods of a login but not a re-authentication"
        )
        return
    step_completed.connect(
        middleware.record_allauth_step, dispatch_uid="session_armor.allauth.step"
    )
