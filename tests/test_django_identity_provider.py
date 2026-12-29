"""Sign-outs an identity provider orders, through Django: views, users, the database."""

from __future__ import annotations

import json
import logging
import time

import django
import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.contrib.sessions.backends.db import SessionStore
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.http import HttpResponse
from django.http.request import UnreadablePostError
from django.test import Client, RequestFactory

from session_armor import SessionConfigurationError
from session_armor.adapters.django import SessionSecurityMiddleware, sessions, signal_view
from session_armor.adapters.django.registry.models import SessionEntry
from session_armor.adapters.django.registry.store import DatabaseSessionRegistry
from session_armor.identity_provider import (
    MAX_SIGNAL_BYTES,
    BackChannelLogout,
    ProviderSession,
    ProviderSessionEnded,
    SignalResponse,
)
from session_armor.registry import ProviderKeys, SessionRecord

from .provider_tokens import FORM, JSON, form

REGISTRY = "session_armor.adapters.django.registry.store.DatabaseSessionRegistry"
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
]


def reads_the_form(get_response):
    """A middleware that looks at every form, as one that logs requests does."""

    def middleware(request):
        str(request.POST)
        return get_response(request)

    return middleware


@pytest.fixture
def site(settings, db):
    settings.SESSION_ARMOR_REGISTRY = REGISTRY
    settings.SESSION_ARMOR_REQUIRE_ESTABLISH = True
    settings.ROOT_URLCONF = "tests.provider_urls"
    settings.MIDDLEWARE = MIDDLEWARE
    if "allauth" in settings.INSTALLED_APPS:
        settings.MIDDLEWARE = [*MIDDLEWARE, "allauth.account.middleware.AccountMiddleware"]
    from . import provider_urls

    provider_urls.heard.clear()
    return provider_urls


@pytest.fixture
def users(db):
    return [
        get_user_model().objects.create_user(name, f"{name}@example.com") for name in ("ann", "bo")
    ]


def browser() -> Client:
    return Client(HTTP_USER_AGENT="Browser/1.0", REMOTE_ADDR="10.0.0.1")


def id_token(site, *, ago: float = 5, **claims) -> dict[str, object]:
    return {"iss": site.ISSUER, "sub": "ann-there", "iat": time.time() - ago, **claims}


def sign_in(user: str, claims: dict[str, object]) -> Client:
    http = browser()
    response = http.post("/callback/", {"user": user, **claims}, content_type=JSON)
    assert response.status_code == 200, response.content[:300]
    return http


def signed_in(http: Client) -> str | None:
    """Who the browser is signed in as, with a session that is trusted."""

    response = http.get("/evidence/")
    if response.status_code == 302:  # to the login page
        return None
    assert response.json()["status"] == "trusted"
    return response.json()["user"]


def logout_token(site, **claims) -> str:
    now = time.time()
    return site.provider.token(
        {
            "iss": site.ISSUER,
            "aud": site.CLIENT,
            "iat": now,
            "exp": now + 120,
            "jti": f"logout-{now}",
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            **claims,
        },
        "logout+jwt",
    )


def deliver(site, url: str = "/logout/", **claims):
    # From the provider's server: no cookie, no CSRF token.
    http = Client(enforce_csrf_checks=True)
    return http.post(url, form(logout_token(site, **claims)), content_type=FORM)


def test_a_logout_at_the_provider_signs_the_user_out_here(
    site, users, caplog, django_capture_on_commit_callbacks
) -> None:
    caplog.set_level(logging.INFO, "security.audit")
    laptop = sign_in("ann", id_token(site, sid="laptop"))
    phone = sign_in("ann", id_token(site, sid="phone"))
    assert signed_in(laptop) == signed_in(phone) == "ann"

    # A test runs in a transaction, and the events wait for it to commit.
    with django_capture_on_commit_callbacks(execute=True):
        response = deliver(site, sub="ann-there", sid="laptop")

    assert (response.status_code, response.content) == (200, b"")
    assert response["Cache-Control"] == "no-store"
    assert signed_in(laptop) is None and signed_in(phone) == "ann"
    events = [json.loads(r.args[1]) for r in caplog.records if r.name == "security.audit"]
    ended = next(event for event in events if event["event"] == "session.ended")
    signal = next(event for event in events if event["event"] == "session.provider_signal")
    assert ended["reason"] == "identity_provider" and ended["count"] == 1
    assert ended["uid"] == str(users[0].pk) and ended["signal"] == signal["signal"]
    assert (signal["type"], signal["issuer"], signal["count"]) == (
        "backchannel-logout",
        site.ISSUER,
        1,
    )
    assert [(signal.session_id, signal.ended) for signal in site.heard] == [("laptop", 1)]


def test_a_sign_in_that_the_provider_ended_meanwhile_is_refused(site, users) -> None:
    claims = id_token(site, sid="laptop")
    assert deliver(site, sid="laptop").status_code == 200

    http = browser()
    response = http.post("/callback/", {"user": "ann", **claims}, content_type=JSON)

    assert response.status_code == 403
    assert http.get("/evidence/").json() == {"user": "", "status": "unverified"}
    assert not SessionEntry.objects.filter(subject=str(users[0].pk)).exists()


def test_a_revocation_names_users_of_this_application(site, users) -> None:
    sessions_of_ann = [sign_in("ann", {}), sign_in("ann", id_token(site))]
    bo = sign_in("bo", {})
    now = time.time()
    claims = {"iss": site.ISSUER, "aud": site.REVOCATION, "iat": now, "exp": now + 300}

    def revoke(email: str, jti: str = "1"):
        bearer = site.provider.token({**claims, "jti": jti}, "global-token-revocation+jwt")
        return Client(enforce_csrf_checks=True).post(
            "/revoke/",
            {"sub_id": {"format": "email", "email": email}},
            content_type=JSON,
            HTTP_AUTHORIZATION=f"Bearer {bearer}",
        )

    assert revoke("nobody@example.com", "0").status_code == 404
    response = revoke("ann@example.com")

    assert (response.status_code, response.content) == (204, b"")
    assert [signed_in(http) for http in sessions_of_ann] == [None, None]
    assert signed_in(bo) == "bo"
    assert site.heard[-1].users == (users[0],) and site.heard[-1].ended == 2
    again = revoke("bo@example.com")
    assert again.status_code == 401 and again["WWW-Authenticate"] == "Bearer"
    assert signed_in(bo) == "bo"


def test_an_id_token_from_before_a_logout_is_no_good_after_the_records_are_pruned(
    site, users, settings, monkeypatch
) -> None:
    settings.SESSION_ARMOR_ABSOLUTE_TIMEOUT = 14_400
    claims = id_token(site, sid="laptop")
    assert deliver(site, sub="ann-there", sid="laptop").status_code == 200
    real = time.time
    for minutes in (30, 95, 200, 239, 241, 600):
        monkeypatch.setattr(time, "time", lambda minutes=minutes: real() + minutes * 60)
        call_command("prune_session_records", verbosity=0)

        response = browser().post("/callback/", {"user": "ann", **claims}, content_type=JSON)

        assert response.status_code == 403, f"signed in {minutes} minutes later"
    assert not SessionEntry.objects.filter(subject=str(users[0].pk)).exists()


def test_a_login_in_the_same_session_does_not_cut_it_off_from_the_provider(
    site, users, settings, monkeypatch
) -> None:
    settings.SESSION_ARMOR_ABSOLUTE_TIMEOUT = 1_800
    settings.SESSION_ARMOR_IDLE_TIMEOUT = 1_200
    http = sign_in("ann", id_token(site, sid="laptop"))
    real = time.time
    # Logins that say nothing of a provider, such as after a second factor. The
    # last is later than a new sign-in could be with that ID token.
    for minutes in (0, 15, 29, 40):
        monkeypatch.setattr(time, "time", lambda minutes=minutes: real() + minutes * 60)
        assert signed_in(http) == "ann"
        assert http.post("/callback/", {"user": "ann"}, content_type=JSON).status_code == 200
    assert signed_in(http) == "ann"

    assert deliver(site, sub="ann-there", sid="laptop").status_code == 200

    assert signed_in(http) is None


def test_a_middleware_that_reads_the_form_first_does_not_matter(site, users, settings) -> None:
    settings.MIDDLEWARE = [
        "tests.test_django_identity_provider.reads_the_form",
        *settings.MIDDLEWARE,
    ]
    http = sign_in("ann", id_token(site, sid="laptop"))

    assert deliver(site, sid="laptop").status_code == 200

    assert signed_in(http) is None


def test_a_view_can_pick_the_receiver_for_each_request(site, users) -> None:
    http = sign_in("ann", id_token(site, sid="laptop"))

    assert deliver(site, "/other/logout/", sid="laptop").status_code == 404
    assert signed_in(http) == "ann"
    assert deliver(site, "/acme/logout/", sid="laptop").status_code == 200
    assert signed_in(http) is None


def test_the_view_answers_only_requests_of_a_server(site) -> None:
    response = Client().get("/logout/")

    assert response.status_code == 405 and response["Allow"] == "POST"
    refused = Client(enforce_csrf_checks=True).post("/logout/", {"logout_token": "x"})
    assert refused.status_code == 400  # a multipart form, and no token
    assert "error_description" in refused.json()


@pytest.mark.skipif(django.VERSION < (5, 1), reason="LoginRequiredMiddleware is newer")
def test_the_view_works_where_every_page_needs_a_login(site, users, settings) -> None:
    http = sign_in("ann", id_token(site, sid="laptop"))
    settings.MIDDLEWARE = [
        *settings.MIDDLEWARE,
        "django.contrib.auth.middleware.LoginRequiredMiddleware",
    ]

    assert deliver(site, sid="laptop").status_code == 200
    assert deliver(site, "/acme/logout/", sid="laptop").status_code == 200
    assert signed_in(http) is None


@pytest.mark.django_db(transaction=True)
def test_the_view_has_no_transaction_around_it(site, monkeypatch) -> None:
    monkeypatch.setitem(connection.settings_dict, "ATOMIC_REQUESTS", True)
    seen: list[bool] = []
    monkeypatch.setattr(
        site.logout, "_on_signal", lambda signal: seen.append(connection.in_atomic_block)
    )

    assert deliver(site, sid="laptop").status_code == 200
    assert deliver(site, "/acme/logout/", sid="laptop").status_code == 200

    assert seen == [False, False]


def test_a_long_request_is_not_read_to_the_end(site) -> None:
    read: list[int] = []

    class Body:
        def read(self, size: int) -> bytes:
            read.append(size)
            return b"e" * size

    request = RequestFactory().post("/logout/", content_type=FORM)
    request._stream, request._read_started = Body(), False

    response = signal_view(site.logout)(request)

    assert response.status_code == 400 and b"too large" in response.content
    assert read == [MAX_SIGNAL_BYTES + 1]


def test_a_request_that_breaks_off_is_refused(site) -> None:
    request = RequestFactory().post("/logout/", content_type=FORM)

    def broken(*_size):
        raise UnreadablePostError("the connection was reset")

    request.read = broken

    assert signal_view(site.logout)(request).status_code == 400


@pytest.mark.parametrize("receiver", [None, BackChannelLogout, "logout"])
def test_a_view_needs_a_receiver_or_a_function(receiver) -> None:
    with pytest.raises(SessionConfigurationError, match="receiver"):
        signal_view(receiver)


def test_a_view_is_named_after_its_receiver(site) -> None:
    assert signal_view(site.logout).__name__ == "back_channel_logout"
    assert signal_view(site.for_tenant).__name__ == "for_tenant"


def test_a_receiver_without_a_registry_is_refused_at_start(settings, site) -> None:
    settings.SESSION_ARMOR_REGISTRY = None

    with pytest.raises(SessionConfigurationError, match="SESSION_ARMOR_REGISTRY"):
        BackChannelLogout(sessions, issuer="i", audience="a", verify=dict)


# --- the sessions module -------------------------------------------------------------------------


def request_of(user, *, session=None):
    request = RequestFactory().get("/")
    request.user, request.session = user, SessionStore() if session is None else session
    return request


def records_of(user):
    return DatabaseSessionRegistry().records(str(user.pk))


def established(user, provider, **options):
    request = request_of(user)
    sessions.establish(request, provider=provider, **options)
    return request


def test_establish_and_end_from_the_sessions_module(site, users) -> None:
    ann, _bo = users
    provider = ProviderSession(site.ISSUER, "ann-there", time.time())
    established(ann, provider, authentication_methods=["pwd", "otp"])
    established(ann, None)

    assert len(records_of(ann)) == 2
    assert sessions.end_provider_sessions(site.ISSUER, subject="ann-there") == 1
    assert len(records_of(ann)) == 1
    # Users of your own, as objects or by their identifiers.
    assert sessions.end_provider_sessions(site.ISSUER, users=[ann]) == 1
    established(ann, None)
    assert sessions.end_provider_sessions(site.ISSUER, users=[str(ann.pk)]) == 1
    assert records_of(ann) == ()


def test_only_a_signed_in_user_can_be_established_with_a_provider(site) -> None:
    provider = ProviderSession(site.ISSUER, "ann-there", time.time())

    with pytest.raises(ValueError, match="subject identifier"):
        established(AnonymousUser(), provider)
    assert not SessionEntry.objects.exists()


class FromTheSession(SessionSecurityMiddleware):
    """The library that signs users in leaves the ID token's claims in the session."""

    def get_provider_session(self, request, user):
        claims = request.session.get("oidc_claims")
        return None if claims is None else ProviderSession.from_id_token(claims)


def test_a_middleware_can_name_the_provider_of_every_sign_in(site, users) -> None:
    ann, _bo = users
    middleware = FromTheSession(lambda _request: HttpResponse("OK"))
    session = SessionStore()
    session["oidc_claims"] = id_token(site, sid="laptop")

    middleware.establish(request_of(ann, session=session))

    (record,) = records_of(ann)
    assert record.provider is not None and record.provider.session is not None
    module = sessions.using(FromTheSession)
    assert module.end_provider_sessions(site.ISSUER, session_id="laptop") == 1


def test_a_hook_that_returns_something_else_is_an_error(site, users) -> None:
    class Wrong(SessionSecurityMiddleware):
        def get_provider_session(self, request, user):
            return {"iss": site.ISSUER}

    session = SessionStore()
    with pytest.raises(TypeError, match="ProviderSession"):
        Wrong(lambda _request: HttpResponse()).establish(request_of(users[0], session=session))
    assert "_sa_nonce" not in session and not SessionEntry.objects.exists()


def test_a_second_establish_keeps_the_key_the_first_one_gave(site, users) -> None:
    request = established(users[0], None)
    key = request.session.session_key

    sessions.establish(request, provider=ProviderSession(site.ISSUER, "x", time.time()))

    # Whoever noted the key in between, as allauth's list of sessions does,
    # still has the right one; a later request gets a new one as always.
    assert request.session.session_key == key
    assert len(records_of(users[0])) == 1
    later = request_of(users[0], session=request.session)
    sessions.establish(later)
    assert later.session.session_key != key


# --- the table --------------------------------------------------------------------------------------


@pytest.mark.django_db
def test_the_provider_of_a_session_is_stored_and_found_with_one_query(
    django_assert_num_queries,
) -> None:
    registry = DatabaseSessionRegistry()
    keys = [ProviderKeys("a" * 64, 5.0, "b" * 64), ProviderKeys("a" * 64, 6.5), None]
    for number, provider in enumerate(keys):
        registry.add(SessionRecord("ann", f"session-{number}", 7.0, 8.0, provider=provider))

    with django_assert_num_queries(1):
        found = registry.provider_records("a" * 64)
    assert {record.session_identifier: record.provider for record in found} == {
        "session-0": keys[0],
        "session-1": keys[1],
    }
    assert [r.session_identifier for r in registry.provider_records("b" * 64)] == ["session-0"]
    assert registry.provider_records("c" * 64) == ()
    # Recorded again without a provider, the session has none.
    registry.add(SessionRecord("ann", "session-0", 7.0, 9.0))
    assert registry.get("ann", "session-0").provider is None


@pytest.mark.skipif(connection.vendor != "sqlite", reason="reads SQLite's query plan")
@pytest.mark.django_db
def test_a_search_by_provider_uses_the_indexes() -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM session_armor_session "
            "WHERE provider_subject = %s OR provider_session = %s",
            ["a", "a"],
        )
        plan = " ".join(str(row[-1]) for row in cursor.fetchall())

    assert "session_armor_prov_subject_idx" in plan and "session_armor_prov_session_idx" in plan


@pytest.mark.django_db(transaction=True)
def test_records_from_before_the_columns_existed_stay_valid() -> None:
    app = "session_armor_registry"

    def migrate(name: str):
        executor = MigrationExecutor(connection)
        executor.migrate([(app, name)])
        return executor.loader.project_state([(app, name)]).apps.get_model(app, "SessionEntry")

    def add(model, identifier: str) -> None:
        model.objects.create(
            subject="ann", session_identifier=identifier, established_at=1.0, last_seen_at=2.0
        )

    try:
        older = migrate("0001_initial")
        add(older, "before")
        migrate("0002_provider_sessions")
        # A server that still runs the release before goes on adding rows.
        add(older, "during the deployment")
    finally:
        migrate("0002_provider_sessions")

    found = DatabaseSessionRegistry().records("ann")
    assert {record.session_identifier for record in found} == {"before", "during the deployment"}
    assert [record.provider for record in found] == [None, None]


def test_the_admin_lists_sessions_and_not_what_signals_leave(site, users, settings) -> None:
    sign_in("ann", id_token(site, sid="laptop"))
    deliver(site, sub="somebody")
    assert SessionEntry.objects.filter(subject__startswith="session-armor:").count() == 1
    settings.INSTALLED_APPS = [
        *settings.INSTALLED_APPS,
        "django.contrib.messages",
        "django.contrib.admin",
    ]
    from django.contrib import admin

    from session_armor.adapters.django.registry.admin import SessionEntryAdmin

    page = SessionEntryAdmin(SessionEntry, admin.site)
    listed = page.get_queryset(RequestFactory().get("/"))

    assert [entry.subject for entry in listed] == [str(users[0].pk)]
    shown = {name for name in page.readonly_fields if name not in (page.exclude or ())}
    assert not any(name.startswith("provider_") for name in shown)


def test_the_answer_of_a_view_is_the_receivers(site, monkeypatch) -> None:
    given = []

    def handle(content_type, body, *, authorization=None):
        given.append((content_type, body, authorization))
        return SignalResponse(418, b"tea", {"X-Pot": "short"})

    monkeypatch.setattr(site.logout, "handle", handle)
    response = Client().post("/logout/", b"abc", content_type="a/b", HTTP_AUTHORIZATION="Bearer x")

    assert (response.status_code, response.content, response["X-Pot"]) == (418, b"tea", "short")
    assert given == [("a/b", b"abc", "Bearer x")]


def test_a_refused_sign_in_leaves_the_session_as_it_was(site, users) -> None:
    sessions.end_provider_sessions(site.ISSUER, subject="ann-there")
    request = request_of(users[0])
    request.session["basket"] = [1]

    with pytest.raises(ProviderSessionEnded):
        sessions.establish(
            request, provider=ProviderSession(site.ISSUER, "ann-there", time.time() - 9)
        )

    assert request.session["basket"] == [1] and "_sa_nonce" not in request.session
    assert records_of(users[0]) == ()
