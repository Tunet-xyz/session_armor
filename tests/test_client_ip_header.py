"""A CDN's one-address client header, read only from the CDN's own networks."""

from __future__ import annotations

import ipaddress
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
)
from session_armor._primitives import header_client_ip, validate_client_ip_header
from session_armor.adapters.django import SessionSecurityMiddleware
from session_armor.adapters.django.utils import get_client_ip

CLOCK = "session_armor.adapters.django.session.time.time"


class User:
    is_authenticated = True
    sub = "user-123"
    email = "test@example.com"

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("user-123")
CDN = ("198.51.100.0/24", "2001:db8:cd::/48")
EDGE = "198.51.100.7"
NETWORKS = tuple(ipaddress.ip_network(value) for value in CDN)


def resolve(peer: str, value: object) -> str:
    return header_client_ip(ipaddress.ip_address(peer), value, NETWORKS)


# --- the rule --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "client"),
    [
        ("203.0.113.9", "203.0.113.9"),
        (" 203.0.113.9 ", "203.0.113.9"),
        ("2001:db8::1", "2001:db8::1"),
        ("::ffff:203.0.113.9", "203.0.113.9"),
    ],
)
def test_a_trusted_peer_supplies_exactly_one_address(value: str, client: str) -> None:
    assert resolve(EDGE, value) == client
    assert resolve("2001:db8:cd::5", value) == client


@pytest.mark.parametrize(
    "value",
    [
        "",
        "203.0.113.9, 198.51.100.7",  # a chain, or the header sent twice
        "203.0.113.9,203.0.113.9",
        "203.0.113.9:51234",
        "[2001:db8::1]:443",
        "unknown",
        "203.0.113",
        "203.0.113.9 ; DROP",
        "fe80::1%eth0",
        "2001:db8::1%evil",
        "\xa0203.0.113.9",
        "203.0.113.9\n",
        None,
        5,
        ["203.0.113.9"],
    ],
)
def test_anything_else_from_a_trusted_peer_is_no_address(value: object) -> None:
    # Never the proxy's own address: that would bind every user to the same one.
    assert resolve(EDGE, value) == ""


def test_from_any_other_peer_the_header_is_refused_and_its_absence_is_a_direct_client() -> None:
    assert resolve("192.0.2.66", "203.0.113.9") == ""
    assert resolve("192.0.2.66", "not-an-address") == ""
    assert resolve("192.0.2.66", "") == "192.0.2.66"
    assert header_client_ip(None, "203.0.113.9", NETWORKS) == ""
    assert header_client_ip(ipaddress.ip_address(EDGE), "203.0.113.9", ()) == ""


@pytest.mark.parametrize("name", ["CF-Connecting-IP", "True-Client-IP", "x-real-ip", "A"])
def test_a_header_name_is_accepted(name: str) -> None:
    assert validate_client_ip_header(name) == name
    assert validate_client_ip_header(None) is None


@pytest.mark.parametrize(
    "name",
    [
        "",
        "X-Forwarded-For",
        "x-forwarded-for",
        "Forwarded",
        "X Real IP",
        "X_Real_IP",
        "X-Real-IP\r\nHost: evil",
        "-leading",
        "h" * 65,
        "Ünicode",
        "Host",
        "cookie",
        "Content-Type",
        "Content-Length",
        "User-Agent",
        "Via",
        "Authorization",
        "X-Forwarded-Proto",
        True,
        b"X-Real-IP",
        ["X-Real-IP"],
    ],
)
def test_other_names_are_refused(name: object) -> None:
    with pytest.raises(ValueError):
        validate_client_ip_header(name)


# --- the engine ------------------------------------------------------------------------------


def guard(**options: object) -> SessionGuard:
    settings: dict[str, object] = {
        "state_key": KEY,
        "client_ip_header": "CF-Connecting-IP",
        "trusted_proxy_cidrs": CDN,
        **options,
    }
    return SessionGuard(SessionArmorConfig(**settings))  # type: ignore[arg-type]


def through_cdn(client: str, *, edge: str = EDGE, user_agent: str = "A/1") -> ClientContext:
    return ClientContext(remote_addr=edge, user_agent=user_agent, proxy_client_ip=client)


def test_the_engine_binds_to_the_client_behind_the_cdn_not_to_the_edge() -> None:
    engine = guard()
    session: dict[str, object] = {}
    engine.establish(session, ALICE, through_cdn("203.0.113.9"), now=NOW)

    assert engine.client_ip(through_cdn("203.0.113.9")) == "203.0.113.9"
    # Another edge of the same CDN, same client: the same session.
    assert engine.evaluate(
        session, ALICE, through_cdn("203.0.113.9", edge="198.51.100.200"), now=NOW + 1
    ).ok
    # The same edge, another client: not the same session.
    assert engine.evaluate(dict(session), ALICE, through_cdn("203.0.113.10"), now=NOW + 2).violation == (
        "fingerprint_mismatch"
    )


def test_the_engine_refuses_a_spoofed_header_and_a_cdn_request_without_one() -> None:
    engine = guard()
    session: dict[str, object] = {}
    engine.establish(session, ALICE, through_cdn("203.0.113.9"), now=NOW)
    spoofed = ClientContext(remote_addr="192.0.2.66", user_agent="A/1", proxy_client_ip="203.0.113.9")
    bare = ClientContext(remote_addr=EDGE, user_agent="A/1")

    # Straight to the origin with the victim's address in the header.
    assert engine.client_ip(spoofed) == ""
    assert not engine.evaluate(dict(session), ALICE, spoofed, now=NOW + 1).ok
    assert engine.client_ip(bare) == ""
    assert not engine.evaluate(dict(session), ALICE, bare, now=NOW + 1).ok
    with pytest.raises(ValueError):
        engine.establish({}, ALICE, bare, now=NOW)


def test_an_ipv4_mapped_peer_and_network_are_read_in_ipv4_form() -> None:
    mapped = guard(trusted_proxy_cidrs=("::ffff:198.51.100.0/120",))

    for peer in (EDGE, f"::ffff:{EDGE}"):
        client = ClientContext(remote_addr=peer, user_agent="A/1", proxy_client_ip="203.0.113.9")
        assert mapped.client_ip(client) == "203.0.113.9"
        assert guard().client_ip(client) == "203.0.113.9"
    outside = ClientContext(
        remote_addr="::ffff:198.51.101.7", user_agent="A/1", proxy_client_ip="203.0.113.9"
    )
    assert mapped.client_ip(outside) == ""


def test_the_widest_networks_a_proxy_tier_can_be_are_accepted() -> None:
    assert guard(trusted_proxy_cidrs=("10.0.0.0/8", "2001::/16")).client_ip(
        ClientContext(remote_addr="10.1.2.3", proxy_client_ip="203.0.113.9")
    ) == "203.0.113.9"


def test_the_chain_and_the_header_ignore_each_other() -> None:
    chained = ClientContext(
        remote_addr=EDGE, forwarded_for="203.0.113.50", proxy_client_ip="203.0.113.9"
    )

    assert guard().client_ip(chained) == "203.0.113.9"
    by_depth = SessionGuard(
        SessionArmorConfig(state_key=KEY, trusted_proxy_depth=1, trusted_proxy_cidrs=CDN)
    )
    assert by_depth.client_ip(chained) == "203.0.113.50"
    # Without either setting, neither header is read.
    assert SessionGuard(SessionArmorConfig(state_key=KEY)).client_ip(chained) == EDGE


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"client_ip_header": "X-Forwarded-For"}, "client_ip_header cannot be"),
        ({"client_ip_header": "bad name"}, "client_ip_header must be"),
        ({"client_ip_header": 5}, "client_ip_header must be"),
        ({"trusted_proxy_cidrs": ()}, "trusted_proxy_cidrs is required when client_ip_header"),
        ({"trusted_proxy_depth": 1}, "set one of them"),
        ({"trusted_proxy_cidrs": ("0.0.0.0/0",)}, "catch-all"),
        ({"trusted_proxy_cidrs": ("0.0.0.0/1", "128.0.0.0/1")}, "broader than"),
        ({"trusted_proxy_cidrs": ("2000::/3",)}, "broader than"),
        ({"trusted_proxy_cidrs": ("::ffff:0.0.0.0/97",)}, "broader than"),
        ({"client_ip_header": "Host"}, "standard request header"),
    ],
)
def test_the_engine_refuses_an_unsafe_configuration(options: dict[str, object], message: str) -> None:
    with pytest.raises(SessionConfigurationError, match=message):
        guard(**options)


# --- Django ----------------------------------------------------------------------------------


def django_request(peer: str, **headers: str):
    request = RequestFactory().get("/", **headers)
    request.META["REMOTE_ADDR"] = peer
    return request


@pytest.fixture
def cdn(settings):
    settings.SESSION_ARMOR_CLIENT_IP_HEADER = "CF-Connecting-IP"
    settings.SESSION_ARMOR_TRUSTED_PROXY_CIDRS = CDN
    return settings


def test_django_reads_the_header_only_from_the_cdn(cdn) -> None:
    header = {"HTTP_CF_CONNECTING_IP": "203.0.113.9"}

    assert get_client_ip(django_request(EDGE, **header)) == "203.0.113.9"
    assert get_client_ip(django_request("192.0.2.66", **header)) == ""
    assert get_client_ip(django_request("192.0.2.66")) == "192.0.2.66"
    assert get_client_ip(django_request(EDGE)) == ""
    assert get_client_ip(django_request(EDGE, HTTP_CF_CONNECTING_IP="1.1.1.1, 2.2.2.2")) == ""
    # The chain is not read in this mode, and neither is another header.
    assert (
        get_client_ip(
            django_request(EDGE, HTTP_X_FORWARDED_FOR="203.0.113.50", HTTP_X_REAL_IP="203.0.113.51")
        )
        == ""
    )


def test_django_without_the_setting_never_reads_the_header() -> None:
    request = django_request(EDGE, HTTP_CF_CONNECTING_IP="203.0.113.9")

    assert get_client_ip(request) == EDGE


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"SESSION_ARMOR_CLIENT_IP_HEADER": "X-Forwarded-For"}, "CLIENT_IP_HEADER cannot be"),
        ({"SESSION_ARMOR_CLIENT_IP_HEADER": 5}, "CLIENT_IP_HEADER must be"),
        ({"SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ()}, "CIDRs are required"),
        ({"SESSION_ARMOR_TRUSTED_PROXY_DEPTH": 1}, "set one of them"),
        ({"SESSION_ARMOR_CLIENT_IP_HEADER": "Host"}, "standard request header"),
        (
            {"SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ("0.0.0.0/1", "128.0.0.0/1")},
            "broader than",
        ),
    ],
)
def test_django_refuses_an_unsafe_configuration_on_a_request(
    cdn, overrides: dict[str, object], message: str
) -> None:
    for name, value in overrides.items():
        setattr(cdn, name, value)

    with pytest.raises(SessionConfigurationError, match=message):
        get_client_ip(django_request(EDGE, HTTP_CF_CONNECTING_IP="203.0.113.9"))


@pytest.mark.django_db
def test_django_sessions_follow_the_client_across_edges(cdn) -> None:
    middleware = SessionSecurityMiddleware(lambda request: HttpResponse("OK"))

    def request_from(edge: str, client: str, session: SessionStore):
        request = django_request(edge, HTTP_CF_CONNECTING_IP=client, HTTP_USER_AGENT="A/1")
        request.user, request.session = User(), session
        return request

    login = request_from(EDGE, "203.0.113.9", SessionStore())
    with patch(CLOCK, return_value=NOW):
        middleware.establish(login)
    login.session.save()
    key = login.session.session_key

    def through(moment: float, *, edge: str, client: str):
        request = request_from(edge, client, SessionStore(session_key=key))
        with patch(CLOCK, return_value=moment):
            response = middleware(request)
        request.session.save()
        return request, response

    # Another edge of the CDN, the same client: the same session.
    assert through(NOW + 1, edge="198.51.100.200", client="203.0.113.9")[1].status_code == 200
    # Straight to the origin with the right header: refused, and the session ends.
    request, response = through(NOW + 2, edge="192.0.2.66", client="203.0.113.9")
    assert response.status_code == 302
    assert not request.session_assurance.trusted


# --- Starlette and Flask ---------------------------------------------------------------------


def test_starlette_reads_the_configured_header_and_refuses_one_sent_twice() -> None:
    pytest.importorskip("httpx")
    pytest.importorskip("itsdangerous")
    applications = pytest.importorskip("starlette.applications")
    from starlette.middleware.sessions import SessionMiddleware
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from session_armor.adapters.starlette import SessionArmorMiddleware, establish_session
    from tests.starlette_client import connected

    def identity(connection):
        user = connection.session.get("user")
        return None if user is None else SessionIdentity(user)

    async def login(request):
        request.session["user"] = "alice"
        establish_session(request, SessionIdentity("alice"))
        return JSONResponse({"ok": True})

    async def me(request):
        return JSONResponse({"status": request.state.session_assurance.status.value})

    app = applications.Starlette(
        routes=[Route("/login", login, methods=["POST"]), Route("/me", me)]
    )
    app.add_middleware(SessionArmorMiddleware, guard=guard(), identity_resolver=identity)
    app.add_middleware(SessionMiddleware, secret_key="s" * 32)
    http = connected(app, headers={"user-agent": "A/1"}, client=(EDGE, 50_000))
    client = {"cf-connecting-ip": "203.0.113.9"}

    assert http.post("/login", headers=client).status_code == 200
    assert http.get("/me", headers=client).json() == {"status": "trusted"}
    # A second copy of the header, as a client might add in front of the CDN's.
    twice = http.get("/me", headers=[("cf-connecting-ip", "203.0.113.9")] * 2)
    assert twice.status_code == 401


def flask_app(*, proxy_fix: bool = False):
    flask = pytest.importorskip("flask")
    from session_armor.adapters.flask import FlaskSessionArmor

    app = flask.Flask(__name__)
    app.secret_key = "s" * 32
    if proxy_fix:
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)  # type: ignore[method-assign]

    def identity():
        user = flask.session.get("user")
        return None if user is None else SessionIdentity(user)

    armor = FlaskSessionArmor(guard(), identity_resolver=identity)
    armor.init_app(app)

    @app.post("/login")
    def login():
        flask.session["user"] = "alice"
        armor.establish(SessionIdentity("alice"))
        return {"ok": True}

    @app.get("/me")
    def me():
        return {"status": flask.g.session_assurance.status.value}

    return app


THROUGH_CDN = {"CF-Connecting-IP": "203.0.113.9", "User-Agent": "A/1"}


def test_flask_reads_the_configured_header() -> None:
    http = flask_app().test_client()
    base = {"REMOTE_ADDR": EDGE}

    assert http.post("/login", headers=THROUGH_CDN, environ_base=base).status_code == 200
    assert http.get("/me", headers=THROUGH_CDN, environ_base=base).get_json() == {
        "status": "trusted"
    }
    other = {**THROUGH_CDN, "CF-Connecting-IP": "203.0.113.10"}
    assert http.get("/me", headers=other, environ_base=base).status_code == 401


def test_flask_refuses_a_repeated_header_and_one_sent_straight_to_the_application() -> None:
    base = {"REMOTE_ADDR": EDGE}
    for headers, peer in (
        ([("CF-Connecting-IP", "203.0.113.9")] * 2 + [("User-Agent", "A/1")], base),
        (THROUGH_CDN, {"REMOTE_ADDR": "192.0.2.66"}),
    ):
        http = flask_app().test_client()
        assert http.post("/login", headers=THROUGH_CDN, environ_base=base).status_code == 200
        assert http.get("/me", headers=headers, environ_base=peer).status_code == 401


def test_flask_behind_proxyfix_still_checks_the_address_that_connected() -> None:
    # ProxyFix replaces the peer with an X-Forwarded-For entry, which a client
    # that reaches the application directly can set to one of the CDN's addresses.
    http = flask_app(proxy_fix=True).test_client()
    edge = {"REMOTE_ADDR": EDGE}
    assert http.post("/login", headers=THROUGH_CDN, environ_base=edge).status_code == 200
    assert http.get("/me", headers=THROUGH_CDN, environ_base=edge).status_code == 200

    forged = {**THROUGH_CDN, "X-Forwarded-For": EDGE}
    direct = http.get("/me", headers=forged, environ_base={"REMOTE_ADDR": "192.0.2.66"})

    assert direct.status_code == 401
