"""The code in docs/identity-provider.md, run as it is written there.

What the guide leaves to the reader (a guard, users, a customer's settings)
is supplied by the tests, and the provider's keys come from a server here.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import threading
import time
import types
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from session_armor import (
    ClientContext,
    InMemorySessionRegistry,
    SessionArmorConfig,
    SessionGuard,
    SessionIdentity,
)
from session_armor.identity_provider import (
    ACCOUNT_DISABLED,
    SESSION_REVOKED,
    BackChannelLogout,
    ProviderSession,
    SecurityEvents,
)

from .provider_tokens import EVENT, FORM, JSON, Provider, encoded, form

GUIDE = Path(__file__).resolve().parents[1] / "docs" / "identity-provider.md"
BLOCKS = re.findall(r"```python\n(.*?)```", GUIDE.read_text(encoding="utf-8"), re.DOTALL)
# Each block of the guide by a line that only it has.
RECIPE = "provider_keys = jwt.PyJWKClient("
DJANGO_LOGIN = "def signed_in(request, user, claims):"
DJANGO_VIEW = 'path("oidc/logout/", signal_view(provider_logout)),'
FASTAPI_VIEW = 'app.add_api_route("/oidc/logout"'
FLASK_VIEW = 'app.add_url_rule("/oidc/logout"'
OTHER_FRAMEWORKS = "answer = provider_logout.handle("
FIND_USERS = "def find_users(identifier):"
EVENTS = "events = SecurityEvents("
GOOGLE = "google = SecurityEvents("
REVOCATION = "revocation = GlobalTokenRevocation("
CUSTOMERS = "def receiver_for(slug):"
OTHER_WAYS = "sessions.end_provider_sessions("
SAML = "issuer=assertion_issuer,"

ISSUER, CLIENT = "https://login.example.com", "my-client-id"
LOGOUT = "http://schemas.openid.net/event/backchannel-logout"
DESK = ClientContext(remote_addr="192.0.2.7", user_agent="Desk/1.0")
UA = {"User-Agent": "Desk/1.0"}


def code(line: str) -> str:
    """The block of the guide that has this line."""

    (block,) = (block for block in BLOCKS if line in block)
    return block


def run(source: str, **names: object) -> dict[str, object]:
    exec(compile(source, str(GUIDE), "exec"), names)  # noqa: S102
    return names


def test_every_block_of_the_guide_is_run_by_a_test_here() -> None:
    lines = [
        RECIPE,
        DJANGO_LOGIN,
        DJANGO_VIEW,
        FASTAPI_VIEW,
        FLASK_VIEW,
        OTHER_FRAMEWORKS,
        FIND_USERS,
        EVENTS,
        GOOGLE,
        REVOCATION,
        CUSTOMERS,
        OTHER_WAYS,
        SAML,
    ]

    assert sorted(map(code, lines)) == sorted(BLOCKS)


class Site:
    """An application on the engine, with sessions from a provider."""

    def __init__(self) -> None:
        self.guard = SessionGuard(
            SessionArmorConfig(state_key="k" * 32, require_establish=True),
            registry=InMemorySessionRegistry(),
        )

    def sign_in(self, user: str = "alice", **provider: object) -> dict[str, object]:
        named = {"issuer": ISSUER, "subject": "there", "issued_at": time.time() - 9, **provider}
        session: dict[str, object] = {}
        self.guard.establish(
            session, SessionIdentity(user), DESK, provider=ProviderSession(**named)
        )
        return session

    def alive(self, session: dict[str, object], user: str = "alice") -> bool:
        return self.guard.evaluate(dict(session), SessionIdentity(user), DESK).ok


@pytest.fixture
def site() -> Site:
    return Site()


def logout_claims(**claims: object) -> dict[str, object]:
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": CLIENT,
        "iat": now,
        "exp": now + 120,
        "jti": "1",
        "sid": "desk",
        "events": {LOGOUT: {}},
        **claims,
    }


# --- step 1: the recipe -----------------------------------------------------------------------


class KeyServer:
    """Where a provider publishes its keys, and how often it was asked."""

    def __init__(self, keys: list[dict[str, object]]) -> None:
        self.asked, self.status = 0, 200
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                outer.asked += 1
                body = json.dumps({"keys": keys}).encode()
                self.send_response(outer.status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}/jwks.json"
        threading.Thread(target=self._server.serve_forever, args=(0.01,), daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture(scope="module")
def private_keys():
    """The provider's key and another, which it never had."""

    jwt = pytest.importorskip("jwt")
    if tuple(int(part) for part in jwt.__version__.split(".")[:2]) < (2, 14):
        pytest.skip("the guide asks for PyJWT 2.14")
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    return [rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2)]


@pytest.fixture
def key_server(private_keys, monkeypatch) -> Iterator[KeyServer]:
    from jwt.algorithms import RSAAlgorithm

    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    public = RSAAlgorithm.to_jwk(private_keys[0].public_key(), as_dict=True)
    server = KeyServer([{**public, "kid": "one", "use": "sig", "alg": "RS256"}])
    yield server
    server.close()


@pytest.fixture
def verify_token(key_server):
    """The function of the guide, asking the key server of this test."""

    address = '"https://login.example.com/jwks.json"'
    source = code(RECIPE)
    assert source.count(address) == 1
    return run(source.replace(address, repr(key_server.url)))["verify_token"]


def signed(key, claims=None, *, algorithm="RS256", kid="one", **more) -> str:
    import jwt

    return jwt.encode(
        logout_claims(**more) if claims is None else claims,
        key,
        algorithm=algorithm,
        headers={"kid": kid, "typ": "logout+jwt"},
    )


def deliver(site: Site, verify, token: str):
    receiver = BackChannelLogout(site.guard, issuer=ISSUER, audience=CLIENT, verify=verify)
    return receiver.handle(FORM, form(token))


def test_a_token_the_provider_signed_is_good(site, verify_token, private_keys, key_server) -> None:
    for sid in ("desk", "phone", "tablet"):
        session = site.sign_in(session_id=sid)
        assert deliver(site, verify_token, signed(private_keys[0], sid=sid)).status == 200
        assert not site.alive(session)

    assert key_server.asked == 1


def _with_the_public_key_as_a_secret(keys) -> str:
    """The best-known forgery: the public key, used as an HMAC secret."""

    from cryptography.hazmat.primitives import serialization

    secret = (
        keys[0]
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    head = {"alg": "HS256", "kid": "one", "typ": "logout+jwt"}
    message = f"{encoded(head)}.{encoded(logout_claims())}"
    return f"{message}.{encoded(hmac.digest(secret, message.encode(), hashlib.sha256))}"


def _with_other_claims(keys) -> str:
    head, _, signature = signed(keys[0], sid="another").split(".")
    return f"{head}.{encoded(logout_claims())}.{signature}"


@pytest.mark.parametrize(
    "forged",
    [
        lambda keys: signed(keys[1]),
        lambda keys: signed(keys[1], kid="two"),
        lambda keys: signed(keys[0], algorithm="RS512"),
        lambda keys: signed(keys[0], algorithm="PS256"),
        _with_the_public_key_as_a_secret,
        _with_other_claims,
    ],
    ids=["other key", "unknown key", "RS512", "PS256", "HS256", "other claims"],
)
def test_every_other_token_is_refused(site, verify_token, private_keys, forged) -> None:
    session = site.sign_in(session_id="desk")

    response = deliver(site, verify_token, forged(private_keys))

    assert response.status == 400 and b"signature could not be verified" in response.body
    assert site.alive(session)


def test_made_up_keys_do_not_make_it_ask_the_provider_again_and_again(
    site, verify_token, private_keys, key_server
) -> None:
    for number in range(20):
        token = signed(private_keys[1], kid=f"made-up-{number}")
        assert deliver(site, verify_token, token).status == 400

    assert key_server.asked <= 2


@pytest.mark.parametrize("failure", ["refused", "an error"])
def test_the_provider_is_told_to_try_again_when_its_keys_cannot_be_fetched(
    site, verify_token, private_keys, key_server, caplog, failure
) -> None:
    session = site.sign_in(session_id="desk")
    if failure == "refused":
        key_server.close()
    else:
        key_server.status = 500
    events = SecurityEvents(site.guard, issuer=ISSUER, audience=CLIENT, verify=verify_token)

    import jwt

    event = jwt.encode(
        {**logout_claims(), "sub_id": {"format": "opaque", "id": "desk"}},
        private_keys[0],
        algorithm="RS256",
        headers={"kid": "one", "typ": "secevent+jwt"},
    )
    assert events.handle(EVENT, event.encode()).status == 503
    response = deliver(site, verify_token, signed(private_keys[0]))

    assert response.status == 400 and b"server_error" in response.body
    assert site.alive(session)
    assert [r.levelname for r in caplog.records if "could not check" in r.getMessage()] == [
        "ERROR",
        "ERROR",
    ]
    if failure == "an error":
        # It has not learnt the failure by heart.
        key_server.status = 200
        assert deliver(site, verify_token, signed(private_keys[0])).status == 200


@pytest.mark.parametrize(
    ("claims", "why"),
    [
        ({"aud": "someone-else"}, "another recipient"),
        ({"iss": "https://login.example.org"}, "issued by someone else"),
    ],
)
def test_what_the_recipe_leaves_out_the_receiver_checks(
    site, verify_token, private_keys, claims, why
) -> None:
    session = site.sign_in(session_id="desk")

    response = deliver(site, verify_token, signed(private_keys[0], **claims))

    assert response.status == 400 and why in json.loads(response.body)["error_description"]
    assert site.alive(session)


@pytest.mark.parametrize(("ahead", "status"), [(45, 200), (-150, 200), (90, 400), (-200, 400)])
def test_clocks_may_differ_by_a_minute(
    site, verify_token, private_keys, ahead: int, status: int
) -> None:
    """The provider's clock is ahead of ours, or its token took a while."""

    now = int(time.time()) + ahead
    assert (
        deliver(site, verify_token, signed(private_keys[0], iat=now, exp=now + 120)).status
        == status
    )


# --- steps 2 and 3 with Django ----------------------------------------------------------------


@pytest.fixture
def django_site(settings, db):
    """A project whose URLs and callback are the guide's."""

    from django.contrib.auth import get_user_model
    from django.http import JsonResponse
    from django.urls import path

    from session_armor.adapters.django import SessionSecurityMiddleware

    settings.SESSION_ARMOR_REGISTRY = (
        "session_armor.adapters.django.registry.store.DatabaseSessionRegistry"
    )
    settings.SESSION_ARMOR_REQUIRE_ESTABLISH = True
    provider = Provider()
    signed_in = run(code(DJANGO_LOGIN))["signed_in"]
    documented = run(code(DJANGO_VIEW), verify_token=provider.verify)["urlpatterns"]

    def callback(request):
        claims = json.loads(request.body)
        user = get_user_model().objects.get(username=claims.pop("user"))
        return signed_in(request, user, claims)

    def evidence(request):
        return JsonResponse({"status": request.session_assurance.status.value})

    urls = types.ModuleType("the_urls_of_the_guide")
    urls.urlpatterns = [
        *documented,
        path("callback/", callback),
        path("evidence/", evidence),
    ]
    urls.provider = provider
    urls.middleware = SessionSecurityMiddleware
    settings.ROOT_URLCONF = urls
    settings.MIDDLEWARE = [
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "session_armor.adapters.django.SessionSecurityMiddleware",
    ]
    if "allauth" in settings.INSTALLED_APPS:
        settings.MIDDLEWARE.append("allauth.account.middleware.AccountMiddleware")
    template = {"signed_out_there.html": "Signed out there. <a href='/login/'>Sign in</a>"}
    settings.TEMPLATES = [
        {
            "BACKEND": "django.template.backends.django.DjangoTemplates",
            "OPTIONS": {"loaders": [("django.template.loaders.locmem.Loader", template)]},
        }
    ]
    get_user_model().objects.create_user("ann", "Ann@Example.com")
    return urls


def _browser():
    from django.test import Client

    return Client(HTTP_USER_AGENT="Browser/1.0", REMOTE_ADDR="10.0.0.1")


def _callback(http, **claims):
    body = {"user": "ann", "iss": ISSUER, "sub": "ann-there", "iat": time.time() - 9, **claims}
    return http.post("/callback/", body, content_type=JSON)


def _logout_at_the_provider(urls, **claims):
    token = urls.provider.token(logout_claims(**claims), "logout+jwt")
    return _browser().post("/oidc/logout/", form(token), content_type=FORM)


@pytest.mark.parametrize("on_login", [True, False], ids=["establish_on_login", "alone"])
def test_the_django_example(django_site, on_login: bool) -> None:
    from django.contrib.auth.signals import user_logged_in

    from session_armor.adapters.django.registry.models import SessionEntry

    receiver = django_site.middleware.establish_on_login
    if on_login:
        user_logged_in.connect(receiver)
    try:
        laptop, phone = _browser(), _browser()
        for http, sid in ((laptop, "laptop"), (phone, "phone")):
            response = _callback(http, sid=sid)
            assert (response.status_code, response["Location"]) == (302, "/")
        assert SessionEntry.objects.count() == 2

        assert _logout_at_the_provider(django_site, sid="laptop").status_code == 200

        assert laptop.get("/evidence/").status_code == 302  # to the login page
        assert phone.get("/evidence/").json() == {"status": "trusted"}

        # A sign-in the provider ended before it was complete.
        response = _callback(_browser(), sid="laptop")
        assert response.status_code == 403 and b"Signed out there" in response.content
        assert "sessionid" not in response.cookies or not response.cookies["sessionid"].value
    finally:
        user_logged_in.disconnect(receiver)


def test_the_find_users_example(django_site) -> None:
    from django.contrib.auth import get_user_model

    ann = get_user_model().objects.get()
    find_users = run(code(FIND_USERS))["find_users"]

    assert list(find_users({"format": "email", "email": "ann@example.com"})) == [ann]
    assert not find_users({"format": "email", "email": "bo@example.com"})
    assert find_users({"format": "phone_number", "phone_number": "+15550100"}) is None


def test_the_example_for_several_customers(django_site, settings) -> None:
    from django.http import HttpResponse
    from django.urls import path

    from session_armor.adapters.django import sessions, signal_view

    provider, asked = Provider(), []

    class Customer:
        class objects:  # noqa: N801
            @staticmethod
            def filter(slug):
                asked.append(slug)
                known = types.SimpleNamespace(
                    issuer=ISSUER, client_id=CLIENT, verify_token=provider.verify
                )
                return types.SimpleNamespace(first=lambda: known if slug == "acme" else None)

    names = run(
        code(CUSTOMERS),
        Customer=Customer,
        BackChannelLogout=BackChannelLogout,
        sessions=sessions,
        signal_view=signal_view,
        path=path,
    )
    urls = types.ModuleType("the_urls_for_customers")
    urls.urlpatterns = [*names["urlpatterns"], path("", lambda request: HttpResponse())]
    settings.ROOT_URLCONF = urls
    body = form(provider.token(logout_claims(), "logout+jwt"))

    http = _browser()
    for _ in range(2):
        assert http.post("/acme/oidc/logout/", body, content_type=FORM).status_code == 200
    assert http.post("/other/oidc/logout/", body, content_type=FORM).status_code == 404
    assert asked == ["acme", "other"]


def test_the_example_for_a_sign_out_heard_of_in_another_way(django_site) -> None:
    from session_armor.adapters.django import sessions

    laptop, other = _browser(), _browser()
    _callback(laptop, sub="248289761001")
    _callback(other)

    run(code(OTHER_WAYS), sessions=sessions)

    assert laptop.get("/evidence/").status_code == 302
    assert other.get("/evidence/").json() == {"status": "trusted"}


# --- step 3 with other frameworks ---------------------------------------------------------------


def test_the_fastapi_example(site) -> None:
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    app, provider = fastapi.FastAPI(), Provider()
    run(code(FASTAPI_VIEW), app=app, guard=site.guard, verify_token=provider.verify)
    session = site.sign_in(session_id="desk")

    response = TestClient(app).post(
        "/oidc/logout",
        content=form(provider.token(logout_claims(), "logout+jwt")),
        headers={"content-type": FORM},
    )

    assert response.status_code == 200 and not site.alive(session)


def test_the_flask_example(site) -> None:
    flask = pytest.importorskip("flask")
    app, provider = flask.Flask(__name__), Provider()
    run(code(FLASK_VIEW), app=app, guard=site.guard, verify_token=provider.verify)
    session = site.sign_in(session_id="desk")

    response = app.test_client().post(
        "/oidc/logout",
        data=form(provider.token(logout_claims(), "logout+jwt")),
        content_type=FORM,
    )

    assert response.status_code == 200 and not site.alive(session)


def test_the_example_for_any_other_framework(site) -> None:
    provider = Provider()
    session = site.sign_in(session_id="desk")

    answer = run(
        code(OTHER_FRAMEWORKS),
        provider_logout=BackChannelLogout(
            site.guard, issuer=ISSUER, audience=CLIENT, verify=provider.verify
        ),
        content_type=FORM,
        body=form(provider.token(logout_claims(), "logout+jwt")),
        authorization_header=None,
    )["answer"]

    assert (answer.status, answer.body) == (200, b"") and "Cache-Control" in answer.headers
    assert not site.alive(session)


# --- the other receivers --------------------------------------------------------------------------


def _event(kind: str, **claims: object) -> dict[str, object]:
    now = int(time.time())
    payload = claims.pop("payload", {})
    return {"iat": now, "jti": "1", "events": {kind: payload}, **claims}


def test_the_example_for_security_events(site, caplog) -> None:
    caplog.set_level(logging.INFO, "session_armor.session")
    provider = Provider()
    users = {"alice@example.com": "alice"}
    events = run(
        code(EVENTS),
        guard=site.guard,
        verify_token=provider.verify,
        find_users=lambda identifier: users.get(identifier["email"]),
    )["events"]
    session = site.sign_in()

    for address, alive in (("nobody@example.com", True), ("alice@example.com", False)):
        claims = _event(
            SESSION_REVOKED,
            iss="https://example.okta.com",
            aud="https://app.example.com/okta/events",
            sub_id={"format": "email", "email": address},
        )
        token = provider.token(claims, "secevent+jwt").encode()
        assert events.handle(EVENT, token).status == 202
        assert site.alive(session) is alive

    # What the guide says to look for when nothing happens.
    unknown = [record for record in caplog.records if "knows nobody" in record.getMessage()]
    assert [record.levelname for record in unknown] == ["INFO"]
    assert "nobody@example.com" not in caplog.text


def test_the_example_for_google(site) -> None:
    provider = Provider()
    google = run(
        code(GOOGLE),
        SecurityEvents=SecurityEvents,
        guard=site.guard,
        verify_token=provider.verify,
    )["google"]
    sessions = [
        site.sign_in(issuer=issuer, subject="7375626A656374")
        for issuer in ("https://accounts.google.com", "accounts.google.com")
    ]
    subject = {
        "subject_type": "iss-sub",
        "iss": "https://accounts.google.com/",
        "sub": "7375626A656374",
    }
    claims = _event(
        ACCOUNT_DISABLED,
        iss="https://accounts.google.com/",
        aud="1234567890-abc.apps.googleusercontent.com",
        payload={"subject": subject, "reason": "hijacking"},
    )

    assert google.handle(EVENT, provider.token(claims, "JWT").encode()).status == 202
    assert not any(site.alive(session) for session in sessions)


def test_the_example_for_global_token_revocation(site) -> None:
    provider, revoked = Provider(), []
    revocation = run(
        code(REVOCATION),
        guard=site.guard,
        verify_token=provider.verify,
        find_users=lambda identifier: "alice",
        revoke_refresh_tokens=lambda signal: revoked.extend(signal.users),
    )["revocation"]
    session = site.sign_in()
    now = int(time.time())
    token = provider.token(
        {
            "iss": "https://example.okta.com",
            "sub": CLIENT,
            "aud": "https://app.example.com/okta/revoke",
            "iat": now,
            "nbf": now - 300,
            "exp": now + 300,
            "jti": "1",
        },
        "global-token-revocation+jwt",
    )
    body = json.dumps({"sub_id": {"format": "email", "email": "alice@example.com"}}).encode()

    answers = [revocation.handle(JSON, body, authorization=f"Bearer {token}") for _ in range(2)]

    assert [answer.status for answer in answers] == [204, 401]
    assert revoked == ["alice"] and not site.alive(session)


def test_the_example_for_saml() -> None:
    issued_at = time.time()

    found = eval(  # noqa: S307
        code(SAML),
        {
            "ProviderSession": ProviderSession,
            "assertion_issuer": "https://idp.example.com/saml",
            "name_id": "ann",
            "session_index": "_be9967abd904ddcae3c0eb4189adbe3f71e327cf93",
            "issue_instant": issued_at,
        },
    )

    assert found == ProviderSession(
        "https://idp.example.com/saml",
        "ann",
        issued_at,
        "_be9967abd904ddcae3c0eb4189adbe3f71e327cf93",
    )
