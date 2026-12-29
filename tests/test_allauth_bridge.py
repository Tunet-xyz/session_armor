"""The django-allauth bridge, through allauth's own views, records and signal."""

from __future__ import annotations

import inspect
import json
import logging
import re
import time
from importlib.metadata import version
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("allauth")

# As in a served request: django-allauth 65.19 cannot import its records first.
import allauth.account.middleware  # noqa: E402, F401, I001
from allauth.account import signals as allauth_signals  # noqa: E402
from allauth.account.authentication import get_authentication_records  # noqa: E402
from allauth.account.internal.flows.login import record_authentication  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.contrib.auth.signals import user_logged_in  # noqa: E402
from django.contrib.sessions.backends.db import SessionStore  # noqa: E402
from django.http import HttpResponse  # noqa: E402
from django.test import Client, RequestFactory  # noqa: E402

from session_armor.adapters.django import allauth as bridge  # noqa: E402
from session_armor.adapters.django import sessions  # noqa: E402
from session_armor.adapters.django.allauth import (  # noqa: E402
    METHOD_NAMES,
    AllauthSessionSecurityMiddleware,
    authentication_methods,
    connect,
)
from session_armor.adapters.django.session import SessionSecurityMiddleware  # noqa: E402
from session_armor.identity_provider import ProviderSession  # noqa: E402
from session_armor.registry import InMemorySessionRegistry  # noqa: E402

from .provider_tokens import Provider  # noqa: E402

PASSWORD = "correct horse battery staple"
# From django-allauth 65.21, which needs Python 3.11, its records name a user.
needs_records_of_a_user = pytest.mark.skipif(
    len(inspect.signature(get_authentication_records).parameters) < 2,
    reason="this django-allauth release does not tie its records to a user",
)
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.allauth.AllauthSessionSecurityMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "allauth.account.middleware.AccountMiddleware",
]
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]


@pytest.fixture
def site(settings):
    settings.ROOT_URLCONF = "tests.allauth_urls"
    settings.MIDDLEWARE = MIDDLEWARE
    settings.TEMPLATES = TEMPLATES
    settings.INSTALLED_APPS = [*settings.INSTALLED_APPS, "django.contrib.messages"]
    settings.AUTHENTICATION_BACKENDS = [
        "django.contrib.auth.backends.ModelBackend",
        "allauth.account.auth_backends.AuthenticationBackend",
    ]
    settings.ACCOUNT_EMAIL_VERIFICATION = "none"
    settings.SESSION_ARMOR_REQUIRE_ESTABLISH = True
    settings.LOGIN_REDIRECT_URL = "/evidence/"
    connect()
    yield settings
    disconnect()


def disconnect() -> None:
    user_logged_in.disconnect(dispatch_uid="session_armor.allauth.establish")
    allauth_signals.authentication_step_completed.disconnect(
        dispatch_uid="session_armor.allauth.step"
    )
    allauth_signals.user_logged_in.disconnect(dispatch_uid="session_armor.allauth.provider")
    disconnect_credential_changes()


def disconnect_credential_changes() -> None:
    for name in bridge.PASSWORD_CHANGES:
        getattr(allauth_signals, name).disconnect(
            dispatch_uid=f"session_armor.allauth.credential.{name}"
        )


@pytest.fixture
def alice(db):
    return get_user_model().objects.create_user("alice", "alice@example.com", PASSWORD)


def browser() -> Client:
    return Client(HTTP_USER_AGENT="Browser/1.0", REMOTE_ADDR="10.0.0.1")


def sign_in(http: Client) -> None:
    response = http.post("/accounts/login/", {"login": "alice", "password": PASSWORD})
    assert response.status_code == 302, response.content[:300]
    assert response["Location"] == "/evidence/"


@needs_records_of_a_user
@pytest.mark.django_db
def test_a_login_through_allauth_is_established_with_the_password_method(site, alice) -> None:
    http = browser()
    sign_in(http)

    evidence = http.get("/evidence/").json()

    assert evidence["status"] == "trusted"
    assert evidence["methods"] == ["pwd"]


@needs_records_of_a_user
@pytest.mark.django_db
def test_a_reauthentication_through_allauth_is_recorded_when_it_happens(site, alice) -> None:
    http = browser()
    with patch("session_armor.adapters.django.session.time.time", return_value=time.time() - 600):
        sign_in(http)
    before = http.get("/evidence/").json()
    key = http.session.session_key

    response = http.post("/accounts/reauthenticate/", {"password": PASSWORD})

    assert response.status_code == 302, response.content[:300]
    after = http.get("/evidence/").json()
    assert after["status"] == "trusted"
    assert after["methods"] == ["pwd"]
    assert after["times"]["pwd"] >= before["times"]["pwd"] + 590
    # A session that gains privileges gets a new key.
    assert http.session.session_key != key


@pytest.mark.django_db
def test_a_wrong_password_records_nothing(site, alice) -> None:
    http = browser()
    sign_in(http)
    before = http.get("/evidence/").json()

    response = http.post("/accounts/reauthenticate/", {"password": "wrong"})

    assert response.status_code == 200
    assert http.get("/evidence/").json() == before


# --- allauth's records, read directly ---------------------------------------------------------


def request_for(user, session=None):
    request = RequestFactory().get("/")
    request.user = user
    request.session = SessionStore() if session is None else session
    request.META["REMOTE_ADDR"] = "10.0.0.1"
    request.META["HTTP_USER_AGENT"] = "Browser/1.0"
    return request


@needs_records_of_a_user
@pytest.mark.django_db
def test_every_allauth_step_has_its_own_name_and_a_mailed_code_is_not_an_otp(alice) -> None:
    request = request_for(alice)
    record_authentication(request, alice, method="password", username="alice")
    record_authentication(request, alice, method="code", email="alice@example.com")
    record_authentication(request, alice, method="socialaccount", provider="x", uid="1")
    record_authentication(request, alice, method="mfa", id=1, type="totp")
    record_authentication(request, alice, method="mfa", id=2, type="webauthn")
    record_authentication(request, alice, method="mfa", id=3, type="recovery_codes")
    record_authentication(request, alice, method="password_reset")
    record_authentication(request, alice, method="mfa", id=4, type="something_new")
    record_authentication(request, alice, method="a_future_method")

    assert len(get_authentication_records(request, alice)) == 9
    assert authentication_methods(request, alice, max_age=60) == (
        "code",
        "otp",
        "pwd",
        "recovery_code",
        "social",
        "webauthn",
    )
    assert authentication_methods(request, alice, max_age=60, names={"password": "password"}) == (
        "password",
    )
    assert METHOD_NAMES["code"] != "otp" and METHOD_NAMES["password_reset"] is None


@needs_records_of_a_user
@pytest.mark.django_db
def test_only_steps_inside_the_window_and_of_this_user_count(alice) -> None:
    request = request_for(alice)
    record_authentication(request, alice, method="password")
    moment = time.time()

    assert authentication_methods(request, alice, max_age=900, now=moment + 899) == ("pwd",)
    assert authentication_methods(request, alice, max_age=900, now=moment + 901) == ()
    # A record dated after now is not believed.
    assert authentication_methods(request, alice, max_age=900, now=moment - 5) == ()
    other = get_user_model().objects.create_user("bob", "bob@example.com", PASSWORD)
    assert authentication_methods(request, other, max_age=900) == ()


@pytest.mark.django_db
def test_records_that_are_not_what_allauth_writes_are_ignored(alice) -> None:
    request = request_for(alice)
    record_authentication(request, alice, method="password")
    now = time.time()
    request.session["account_authentication_methods"] = [
        "password",
        {"method": "password"},
        {"method": "password", "at": "now"},
        {"method": "password", "at": True},
        {"method": 5, "at": now},
        {"method": "mfa", "at": now},
        {"method": "mfa", "type": 7, "at": now},
        {"method": ["password"], "at": now},
    ]

    assert authentication_methods(request, alice, max_age=900) == ()
    request.session["account_authentication_methods"] = "password"
    assert authentication_methods(request, alice, max_age=900) == ()


@needs_records_of_a_user
@pytest.mark.django_db
def test_the_window_defaults_to_allauths_login_timeout(alice, settings) -> None:
    request = request_for(alice)
    record_authentication(request, alice, method="password")
    middleware = AllauthSessionSecurityMiddleware(lambda request: HttpResponse())

    assert middleware.get_authentication_methods(request, alice) == ("pwd",)
    with patch("session_armor.adapters.django.allauth.time.time", return_value=time.time() + 600):
        assert middleware.get_authentication_methods(request, alice) == ("pwd",)
        settings.ACCOUNT_LOGIN_TIMEOUT = 300
        assert middleware.get_authentication_methods(request, alice) == ()

    class Short(AllauthSessionSecurityMiddleware):
        allauth_login_window = 0.0
        allauth_method_names = {"password": "password"}

    with patch("session_armor.adapters.django.allauth.time.time", return_value=time.time() + 1):
        assert (
            Short(lambda request: HttpResponse()).get_authentication_methods(request, alice) == ()
        )


@pytest.mark.django_db
def test_records_that_are_not_tied_to_a_user_are_not_read(alice, caplog) -> None:
    # Found in review. A release whose function takes the request alone keeps
    # the records of a login that was cancelled: they can be another account's.
    request = request_for(alice)
    record_authentication(request, alice, method="password")
    assert older_records(request)

    with caplog.at_level(logging.WARNING, logger="session_armor.session"):
        with patch("allauth.account.authentication.get_authentication_records", older_records):
            assert authentication_methods(request, alice, max_age=60) == ()
    assert "does not tie its authentication records to a user" in caplog.text


def older_records(request):
    return request.session.get("account_authentication_methods")


@pytest.mark.django_db
def test_with_such_a_release_only_what_is_proven_later_is_recorded(site, alice) -> None:
    # The signal of a re-authentication names its user, whatever the records do.
    with patch("allauth.account.authentication.get_authentication_records", older_records):
        http = browser()
        sign_in(http)
        assert http.get("/evidence/").json()["methods"] == []

        response = http.post("/accounts/reauthenticate/", {"password": PASSWORD})

        assert response.status_code == 302, response.content[:300]
        assert http.get("/evidence/").json()["methods"] == ["pwd"]


@pytest.mark.django_db
def test_a_type_error_inside_allauth_is_not_mistaken_for_an_older_release(alice) -> None:
    request = request_for(alice)
    record_authentication(request, alice, method="password")

    def broken(request, user):
        raise TypeError("a bug of its own")

    with patch("allauth.account.authentication.get_authentication_records", broken):
        with pytest.raises(TypeError, match="a bug of its own"):
            authentication_methods(request, alice, max_age=60)


# --- the receiver -----------------------------------------------------------------------------


@pytest.mark.django_db
def test_a_step_of_a_login_in_progress_is_not_recorded_by_the_receiver(alice, caplog) -> None:
    receiver = AllauthSessionSecurityMiddleware.record_allauth_step
    request = request_for(alice)

    with caplog.at_level(logging.WARNING, logger="session_armor.session"):
        # No verified session on the request: nothing to add a method to.
        receiver(sender=None, request=request, user=alice, method="password")
        receiver(sender=None, request=None, user=alice, method="password")
        receiver(sender=None, request=request, user=None, method="password")
        receiver(sender=None, request=request, user=alice, method="password_reset")
        receiver(sender=None, request=request, user=alice, method=None)

    assert caplog.records == []
    assert "_sa_auth" not in request.session


@pytest.mark.django_db
def test_the_receiver_records_only_for_the_signed_in_user_and_never_raises(alice, caplog) -> None:
    middleware = AllauthSessionSecurityMiddleware(lambda request: HttpResponse())
    login = request_for(alice)
    middleware.establish(login, authentication_methods=["pwd"])
    login.session.save()
    request = request_for(alice, SessionStore(session_key=login.session.session_key))
    AllauthSessionSecurityMiddleware(lambda request: HttpResponse())(request)
    assert request.session_assurance.trusted
    bob = get_user_model().objects.create_user("bob", "bob@example.com", PASSWORD)
    receiver = AllauthSessionSecurityMiddleware.record_allauth_step

    receiver(sender=None, request=request, user=bob, method="mfa", type="totp")
    assert request.session_assurance.authentication_methods == ("pwd",)

    receiver(sender=None, request=request, user=alice, method="mfa", type="totp", id=1)
    assert request.session_assurance.authentication_methods == ("otp", "pwd")

    with (
        patch.object(SessionSecurityMiddleware, "record_authentication", side_effect=RuntimeError),
        caplog.at_level(logging.WARNING, logger="session_armor.session"),
    ):
        receiver(sender=None, request=request, user=alice, method="password")
    assert len(caplog.records) == 1


def test_connect_needs_a_middleware_with_the_mixin() -> None:
    for wrong in (SessionSecurityMiddleware, bridge.AllauthAuthenticationMethods, object, "x"):
        with pytest.raises(TypeError):
            connect(wrong)  # type: ignore[arg-type]


def test_connect_without_the_signal_still_establishes_logins(caplog) -> None:
    with (
        patch.object(allauth_signals, "authentication_step_completed", None),
        caplog.at_level(logging.WARNING, logger="session_armor.session"),
    ):
        connect()
    try:
        assert "authentication_step_completed" in caplog.text
        assert user_logged_in.has_listeners()
    finally:
        disconnect()


# --- a changed credential ends the other sessions ---------------------------------------------


@pytest.fixture
def registry(settings):
    settings.SESSION_ARMOR_REGISTRY = InMemorySessionRegistry()
    return settings.SESSION_ARMOR_REGISTRY


def audit_events(caplog) -> list[dict]:
    return [
        json.loads(record.getMessage().split(" ", 1)[1])
        for record in caplog.records
        if record.name == "security.audit"
    ]


@pytest.mark.django_db
def test_a_login_and_a_logout_are_one_session_in_the_audit_log(
    registry, site, alice, caplog
) -> None:
    """allauth's views establish it in more than one step."""

    caplog.set_level(logging.INFO, "security.audit")
    http = browser()

    sign_in(http)
    http.get("/evidence/")
    http.post("/accounts/logout/")

    began, ended = audit_events(caplog)
    assert (began["event"], began["uid"]) == ("session.established", str(alice.pk))
    assert (ended["event"], ended["reason"]) == ("session.ended", "signed_out")
    assert began["sid"] == ended["sid"]
    assert registry.records(str(alice.pk)) == ()


@pytest.mark.django_db
def test_a_password_changed_through_allauth_ends_the_other_sessions(
    registry, site, alice, caplog
) -> None:
    laptop, phone = browser(), Client(HTTP_USER_AGENT="Phone/1.0", REMOTE_ADDR="10.0.0.2")
    sign_in(laptop)
    sign_in(phone)
    assert len(registry.records(str(alice.pk))) == 2

    with caplog.at_level(logging.INFO, logger="security.audit"):
        response = laptop.post(
            "/accounts/password/change/",
            {
                "oldpassword": PASSWORD,
                "password1": "a new horse 4 staple",
                "password2": "a new horse 4 staple",
            },
        )

    assert response.status_code == 302, response.content[:300]
    # The record of the other session is gone, not only its Django login.
    assert len(registry.records(str(alice.pk))) == 1
    assert laptop.get("/evidence/").json()["status"] == "trusted"
    # Django signs the phone out as well, because the password's hash changed.
    assert phone.get("/evidence/").json()["status"] == "unverified"
    (ended,) = [e for e in audit_events(caplog) if e["event"] == "session.ended"]
    assert (ended["reason"], ended["credential"], ended["count"]) == (
        "credential_changed",
        "password_changed",
        1,
    )


@pytest.mark.django_db
def test_a_password_reset_from_a_signed_out_browser_ends_every_session(
    registry, site, alice
) -> None:
    laptop = browser()
    sign_in(laptop)
    reset = RequestFactory().post("/accounts/password/reset/key/")
    reset.session = SessionStore()
    reset.user = alice

    allauth_signals.password_reset.send(sender=type(alice), request=reset, user=alice)

    assert list(registry.records(str(alice.pk))) == []
    # This time only SessionArmor acts: the signal alone changed no password hash.
    assert laptop.get("/evidence/").status_code == 302


@pytest.mark.django_db
def test_connecting_no_credential_change_leaves_the_other_sessions(registry, site, alice) -> None:
    disconnect_credential_changes()
    connect(end_other_sessions_on=())
    laptop, phone = browser(), Client(HTTP_USER_AGENT="Phone/1.0", REMOTE_ADDR="10.0.0.2")
    sign_in(laptop)
    sign_in(phone)

    allauth_signals.password_changed.send(
        sender=type(alice), request=laptop.get("/evidence/").wsgi_request, user=alice
    )

    assert len(registry.records(str(alice.pk))) == 2


def test_connect_takes_only_the_changes_allauth_announces() -> None:
    for wrong in (["password"], ["password_changed", "sms_changed"], "password_changed"):
        with pytest.raises(ValueError, match="end_other_sessions_on takes names from"):
            connect(end_other_sessions_on=wrong)
    assert bridge.PASSWORD_CHANGES == ("password_changed", "password_set", "password_reset")
    assert set(bridge.PASSWORD_CHANGES) < set(bridge.CREDENTIAL_CHANGES)


def test_a_second_factor_change_needs_allauths_mfa_application() -> None:
    try:
        from allauth.mfa import signals as mfa_signals
    except Exception:
        with pytest.raises(ValueError, match="needs allauth.mfa"):
            connect(end_other_sessions_on=["mfa_removed"])
    else:
        connect(end_other_sessions_on=["mfa_added", "mfa_removed", "mfa_reset"])
        try:
            for name in ("added", "removed", "reset"):
                assert getattr(mfa_signals, f"authenticator_{name}").has_listeners()
        finally:
            for name in ("added", "removed", "reset"):
                getattr(mfa_signals, f"authenticator_{name}").disconnect(
                    dispatch_uid=f"session_armor.allauth.credential.mfa_{name}"
                )
    disconnect()


# --- a social login says which session at the provider it came from ---------------------------

ISSUER = "https://idp.example.com"
CLAIMS = {"iss": ISSUER, "sub": "00u1", "iat": 1_800_000_000, "sid": "s-1"}


def social(extra_data: object) -> SimpleNamespace:
    return SimpleNamespace(account=SimpleNamespace(extra_data=extra_data))


@pytest.mark.parametrize(
    ("sociallogin", "found"),
    [
        (social({"userinfo": {"sub": "00u1"}, "id_token": CLAIMS}), True),
        (social(CLAIMS), True),  # as for Google
        (social({"userinfo": {"sub": "00u1"}}), False),
        (social({"id": 7, "login": "octocat"}), False),
        (social({"id_token": "e30.e30.x"}), False),
        (social({"id_token": {**CLAIMS, "iat": None}}), False),
        (social(None), False),
        (SimpleNamespace(), False),
        (None, False),
    ],
)
def test_the_providers_session_is_read_from_the_claims_allauth_decoded(sociallogin, found) -> None:
    provider = bridge.provider_session(sociallogin)

    assert provider == (ProviderSession(ISSUER, "00u1", 1_800_000_000, "s-1") if found else None)


class StandIn:
    """Answers the calls allauth makes to an OpenID Connect provider."""

    email_verified = True

    def __init__(self) -> None:
        self.claims = {
            "iss": ISSUER,
            "aud": "app",
            "sub": "00u1",
            "sid": "s-1",
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
        }

    def __enter__(self) -> StandIn:
        return self

    def __exit__(self, *_error: object) -> None:
        return None

    def get(self, url: str, **_options: object):
        if url == f"{ISSUER}/.well-known/openid-configuration":
            content = {
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token",
                "userinfo_endpoint": f"{ISSUER}/userinfo",
                "jwks_uri": f"{ISSUER}/keys",
            }
        else:
            assert url == f"{ISSUER}/userinfo", url
            content = {
                "sub": "00u1",
                "email": "alice@idp.example.com",
                "email_verified": self.email_verified,
            }
        return self._answer(content)

    def request(self, method: str, url: str, **_options: object):
        assert (method, url) == ("POST", f"{ISSUER}/token")
        return self._answer(
            {
                "access_token": "opaque",
                "token_type": "Bearer",
                "id_token": Provider().token(self.claims, "JWT"),
            }
        )

    @staticmethod
    def _answer(content: dict[str, object]) -> SimpleNamespace:
        return SimpleNamespace(
            status_code=200,
            headers={"content-type": "application/json"},
            text=json.dumps(content),
            content=json.dumps(content).encode(),
            json=lambda: content,
            raise_for_status=lambda: None,
        )


@pytest.fixture
def social_site(site, registry, monkeypatch):
    """The site with an OpenID Connect provider, through allauth's own views."""

    if "allauth.socialaccount" not in site.INSTALLED_APPS:
        pytest.skip('needs django-allauth\'s "socialaccount" extra')
    if tuple(int(part) for part in version("django-allauth").split(".")[:2]) < (65, 11):
        pytest.skip("this django-allauth release does not keep the claims of the ID token")
    site.SOCIALACCOUNT_PROVIDERS = {
        "openid_connect": {
            "APPS": [
                {
                    "provider_id": "idp",
                    "name": "IdP",
                    "client_id": "app",
                    "secret": "not a secret",
                    "settings": {"server_url": ISSUER},
                }
            ]
        }
    }
    provider = StandIn()
    monkeypatch.setattr(
        "allauth.socialaccount.adapter.DefaultSocialAccountAdapter.get_requests_session",
        lambda self: provider,
    )
    return provider


def sign_in_through(http: Client, before_callback=lambda: None):
    started = http.post("/accounts/oidc/idp/login/")
    assert started.status_code == 302, started.content[:300]
    state = parse_qs(urlsplit(started["Location"]).query)["state"][0]
    before_callback()
    return http.get("/accounts/oidc/idp/login/callback/", {"code": "c", "state": state})


@pytest.mark.django_db
def test_a_provider_can_end_a_session_that_began_with_a_social_login(social_site, registry) -> None:
    http = browser()

    assert sign_in_through(http)["Location"] == "/evidence/"

    evidence = http.get("/evidence/").json()
    user = get_user_model().objects.get(email="alice@idp.example.com")
    (record,) = registry.records(str(user.pk))
    assert evidence["status"] == "trusted"
    assert record.provider is not None and record.provider.session is not None
    assert sessions.end_provider_sessions(ISSUER, session_id="s-1") == 1
    assert http.get("/evidence/").status_code == 302


@needs_records_of_a_user
@pytest.mark.django_db
def test_a_social_login_records_its_method_beside_its_provider(
    social_site, registry, caplog
) -> None:
    caplog.set_level(logging.INFO, "security.audit")
    http = browser()

    sign_in_through(http)

    # Established at the login and again for the provider: one session.
    (began,) = audit_events(caplog)
    assert (began["event"], began["issuer"], began["methods"]) == (
        "session.established",
        ISSUER,
        ["social"],
    )
    assert http.get("/evidence/").json()["methods"] == ["social"]


@pytest.mark.django_db
def test_a_social_login_the_provider_ended_meanwhile_is_not_established(
    social_site, registry, caplog
) -> None:
    http = browser()

    response = sign_in_through(
        http, before_callback=lambda: sessions.end_provider_sessions(ISSUER, subject="00u1")
    )

    # allauth's view goes on as if it had worked; the next request does not.
    assert response["Location"] == "/evidence/"
    assert "left a social login unestablished" in caplog.text
    # The session that began a moment before the refusal never was one.
    (refused,) = audit_events(caplog)
    assert (refused["event"], refused["reason"]) == ("session.refused", "identity_provider")
    assert http.get("/evidence/").status_code == 302
    user = get_user_model().objects.get(email="alice@idp.example.com")
    assert registry.records(str(user.pk)) == ()


@pytest.mark.django_db
def test_a_provider_that_cannot_be_recorded_does_not_fail_allauths_view(
    site, registry, alice, caplog, monkeypatch
) -> None:
    def broken(self, key):
        raise RuntimeError("the registry")

    monkeypatch.setattr(InMemorySessionRegistry, "records", broken)
    request = RequestFactory().get("/")
    request.user, request.session = alice, SessionStore()

    AllauthSessionSecurityMiddleware.record_allauth_provider(
        request=request, user=alice, sociallogin=social(CLAIMS)
    )

    assert "could not record the identity provider" in caplog.text
    # Not established, so the next request is refused.
    assert "_sa_nonce" not in request.session


@pytest.mark.django_db
def test_without_a_registry_a_social_login_stays_as_it_was(alice, caplog) -> None:
    request = RequestFactory().get("/")
    request.user, request.session = alice, SessionStore()

    for sociallogin in (social(CLAIMS), social({}), None):
        AllauthSessionSecurityMiddleware.record_allauth_provider(
            request=request, user=alice, sociallogin=sociallogin, signal=None
        )

    assert dict(request.session.items()) == {} and caplog.records == []


@pytest.mark.django_db
def test_a_social_login_that_is_interrupted_is_recorded_when_it_is_complete(
    social_site, registry, settings, mailoutbox
) -> None:
    settings.ACCOUNT_EMAIL_VERIFICATION = "mandatory"
    settings.ACCOUNT_LOGIN_ON_EMAIL_CONFIRMATION = True
    social_site.email_verified = False
    http = browser()

    # allauth keeps the login in the session until the address is confirmed.
    assert sign_in_through(http)["Location"] == "/accounts/confirm-email/"
    user = get_user_model().objects.get(email="alice@idp.example.com")
    assert registry.records(str(user.pk)) == ()
    link = re.search(r"http://testserver(/accounts/confirm-email/\S+)", mailoutbox[0].body)
    assert http.post(link.group(1)).status_code == 302

    assert http.get("/evidence/").json()["status"] == "trusted"
    assert sessions.end_provider_sessions(ISSUER, session_id="s-1") == 1
    assert http.get("/evidence/").status_code == 302
