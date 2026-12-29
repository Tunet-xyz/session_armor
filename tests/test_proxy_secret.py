"""A secret that shows a request came through your own configuration of a proxy."""

from __future__ import annotations

import ipaddress
import re

import django
import pytest
from django.test import RequestFactory, override_settings
from django.views.debug import SafeExceptionReporterFilter

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor._primitives import proxy_is_proved, validate_proxy_secret
from session_armor.adapters.django import checks as armor_checks
from session_armor.adapters.django.utils import get_client_ip
from tests.test_checks import HARDENED, deployment

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("user-123")
CDN = ("198.51.100.0/24", "2001:db8:cd::/48")
EDGE = "198.51.100.7"
NETWORKS = tuple(ipaddress.ip_network(value) for value in CDN)
SECRET = "origin-" + "s" * 40
OLD_SECRET = "origin-" + "o" * 40
HEADER = "X-Origin-Auth"


class HidesVerify(SafeExceptionReporterFilter):
    hidden_settings = re.compile("VERIFY|SECRET", re.IGNORECASE)


class NoPattern:
    """A filter of the project's own, with rules this package cannot read."""


def digests(*secrets: str) -> tuple[bytes, ...]:
    return validate_proxy_secret(HEADER, secrets, "CF-Connecting-IP")[1]


# --- the rule --------------------------------------------------------------------------------


def test_a_peer_in_the_proxy_networks_must_send_one_of_the_secrets() -> None:
    accepted = digests(SECRET, OLD_SECRET)
    edge = ipaddress.ip_address(EDGE)

    assert proxy_is_proved(edge, SECRET, NETWORKS, accepted)
    assert proxy_is_proved(edge, OLD_SECRET, NETWORKS, accepted)
    assert proxy_is_proved(ipaddress.ip_address("2001:db8:cd::5"), SECRET, NETWORKS, accepted)
    for value in (
        "",
        SECRET[:-1],
        SECRET + "x",
        SECRET.upper(),
        f" {SECRET}",
        f"{SECRET},{SECRET}",  # the header sent twice
        f"{SECRET},{OLD_SECRET}",
        None,
        5,
        [SECRET],
        SECRET.encode(),
        "\ud800",
    ):
        assert not proxy_is_proved(edge, value, NETWORKS, accepted), value


def test_a_peer_outside_the_networks_is_not_a_proxy_and_is_not_asked() -> None:
    accepted = digests(SECRET)
    direct = ipaddress.ip_address("192.0.2.66")

    assert proxy_is_proved(direct, "", NETWORKS, accepted)
    assert proxy_is_proved(direct, "wrong", NETWORKS, accepted)
    assert proxy_is_proved(None, "", NETWORKS, accepted)


@pytest.mark.parametrize(
    ("header", "secrets", "message"),
    [
        (None, (SECRET,), "the header that carries one is not"),
        (HEADER, (), "no secret is"),
        (HEADER, SECRET, "sequence"),
        (HEADER, (b"s" * 40,), "32 to 512"),
        (HEADER, ("short",), "32 to 512"),
        (HEADER, ("s" * 513,), "32 to 512"),
        (HEADER, ("s" * 31 + ",",), "32 to 512"),
        (HEADER, ("s" * 31 + " ",), "32 to 512"),
        (HEADER, ("s" * 31 + "\u00e9",), "32 to 512"),
        (HEADER, ("s" * 31 + "\n",), "32 to 512"),
        (HEADER, (SECRET, SECRET), "repeats"),
        (HEADER, tuple(f"{index}{SECRET}" for index in range(9)), "more than 8"),
        ("X_Origin_Auth", (SECRET,), "HTTP header name"),
        (5, (SECRET,), "HTTP header name"),
        ("Authorization", (SECRET,), "standard request header"),
        ("Cookie", (SECRET,), "standard request header"),
        ("X-Forwarded-For", (SECRET,), "standard request header"),
        ("cf-connecting-ip", (SECRET,), "carries the client address"),
    ],
)
def test_an_unusable_secret_configuration_is_refused(
    header: object, secrets: object, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        validate_proxy_secret(header, secrets, "CF-Connecting-IP")


def test_nothing_configured_is_nothing_checked() -> None:
    assert validate_proxy_secret(None, (), None) == (None, ())
    assert validate_proxy_secret(None, [], "CF-Connecting-IP") == (None, ())


# --- the engine ------------------------------------------------------------------------------


def guard(**options: object) -> SessionGuard:
    settings: dict[str, object] = {
        "state_key": KEY,
        "client_ip_header": "CF-Connecting-IP",
        "trusted_proxy_cidrs": CDN,
        "proxy_secret_header": HEADER,
        "proxy_secrets": (SECRET,),
        **options,
    }
    return SessionGuard(SessionArmorConfig(**settings))  # type: ignore[arg-type]


def through_cdn(client: str = "203.0.113.9", *, secret: str = SECRET) -> ClientContext:
    return ClientContext(
        remote_addr=EDGE, user_agent="A/1", proxy_client_ip=client, proxy_secret=secret
    )


def test_the_engine_believes_the_cdn_only_with_the_secret() -> None:
    engine = guard()
    session: dict[str, object] = {}
    engine.establish(session, ALICE, through_cdn(), now=NOW)

    assert engine.client_ip(through_cdn()) == "203.0.113.9"
    assert engine.evaluate(dict(session), ALICE, through_cdn(), now=NOW + 1).ok
    # Another customer of the same CDN, pointing its own configuration at this
    # origin, connects from the same networks and writes the header itself.
    for secret in ("", "guess-" + "g" * 40):
        other = through_cdn(secret=secret)
        assert engine.client_ip(other) == ""
        assert not engine.evaluate(dict(session), ALICE, other, now=NOW + 1).ok
        with pytest.raises(ValueError):
            engine.establish({}, ALICE, other, now=NOW)
    # A direct client is still a direct client, and is not asked for the secret.
    assert engine.client_ip(ClientContext(remote_addr="192.0.2.66")) == "192.0.2.66"


def test_two_secrets_are_accepted_while_one_replaces_the_other() -> None:
    engine = guard(proxy_secrets=[OLD_SECRET, SECRET])

    assert engine.config.proxy_secrets == (OLD_SECRET, SECRET)
    assert engine.client_ip(through_cdn(secret=OLD_SECRET)) == "203.0.113.9"
    assert engine.client_ip(through_cdn(secret=SECRET)) == "203.0.113.9"
    assert guard().client_ip(through_cdn(secret=OLD_SECRET)) == ""


def test_the_secret_applies_to_a_forwarded_chain_too() -> None:
    engine = guard(client_ip_header=None, trusted_proxy_depth=1)

    def chain(secret: str, forwarded: str = "203.0.113.9") -> ClientContext:
        return ClientContext(remote_addr=EDGE, forwarded_for=forwarded, proxy_secret=secret)

    assert engine.client_ip(chain(SECRET)) == "203.0.113.9"
    assert engine.client_ip(chain("")) == ""
    # Without a chain, the proxy's own address is not the client either.
    assert engine.client_ip(chain("", forwarded="")) == ""
    assert engine.client_ip(chain(SECRET, forwarded="")) == EDGE


def test_the_secrets_stay_out_of_reprs() -> None:
    engine = guard()

    assert SECRET not in repr(engine.config)
    assert SECRET not in repr(through_cdn())
    assert "proxy_secret_header='X-Origin-Auth'" in repr(engine.config)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"proxy_secrets": ()}, "no secret is"),
        ({"proxy_secret_header": None}, "the header that carries one is not"),
        ({"proxy_secret_header": "CF-Connecting-IP"}, "carries the client address"),
        ({"proxy_secrets": ("short",)}, "32 to 512"),
        ({"client_ip_header": None}, "used with trusted_proxy_depth or client_ip_header"),
    ],
)
def test_the_engine_refuses_an_unusable_configuration(
    options: dict[str, object], message: str
) -> None:
    with pytest.raises(SessionConfigurationError, match=message):
        guard(**options)


# --- Django ----------------------------------------------------------------------------------

DJANGO = {
    "SESSION_ARMOR_CLIENT_IP_HEADER": "CF-Connecting-IP",
    "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": CDN,
    "SESSION_ARMOR_PROXY_SECRET_HEADER": HEADER,
    "SESSION_ARMOR_PROXY_SECRETS": [SECRET],
}


def django_request(peer: str, **headers: str):
    request = RequestFactory().get("/", **headers)
    request.META["REMOTE_ADDR"] = peer
    return request


def test_django_believes_the_cdn_only_with_the_secret() -> None:
    client = {"HTTP_CF_CONNECTING_IP": "203.0.113.9"}
    with override_settings(**DJANGO):
        assert get_client_ip(django_request(EDGE, **client, HTTP_X_ORIGIN_AUTH=SECRET)) == (
            "203.0.113.9"
        )
        assert get_client_ip(django_request(EDGE, **client)) == ""
        assert get_client_ip(django_request(EDGE, **client, HTTP_X_ORIGIN_AUTH="wrong")) == ""
        assert (
            get_client_ip(django_request(EDGE, **client, HTTP_X_ORIGIN_AUTH=f"{SECRET},{SECRET}"))
            == ""
        )
        assert get_client_ip(django_request("192.0.2.66")) == "192.0.2.66"
        assert (
            get_client_ip(django_request("192.0.2.66", **client, HTTP_X_ORIGIN_AUTH=SECRET)) == ""
        )


def test_django_applies_the_secret_to_a_forwarded_chain() -> None:
    chain = {
        **DJANGO,
        "SESSION_ARMOR_CLIENT_IP_HEADER": None,
        "SESSION_ARMOR_TRUSTED_PROXY_DEPTH": 1,
    }
    forwarded = {"HTTP_X_FORWARDED_FOR": "203.0.113.9"}
    with override_settings(**chain):
        assert get_client_ip(django_request(EDGE, **forwarded, HTTP_X_ORIGIN_AUTH=SECRET)) == (
            "203.0.113.9"
        )
        assert get_client_ip(django_request(EDGE, **forwarded)) == ""
        assert get_client_ip(django_request(EDGE)) == ""
        assert get_client_ip(django_request(EDGE, HTTP_X_ORIGIN_AUTH=SECRET)) == EDGE


def test_the_engine_and_django_agree() -> None:
    engine = guard()
    with override_settings(**DJANGO):
        for peer in (EDGE, "2001:db8:cd::5", "192.0.2.66", "not-an-address"):
            for address in ("203.0.113.9", "", "1.1.1.1, 2.2.2.2"):
                for secret in (SECRET, "", OLD_SECRET, f"{SECRET},{SECRET}"):
                    headers = {}
                    if address:
                        headers["HTTP_CF_CONNECTING_IP"] = address
                    if secret:
                        headers["HTTP_X_ORIGIN_AUTH"] = secret
                    context = ClientContext(
                        remote_addr=peer, proxy_client_ip=address, proxy_secret=secret
                    )
                    assert get_client_ip(django_request(peer, **headers)) == engine.client_ip(
                        context
                    ), (peer, address, secret)


def ids(messages) -> list[str]:
    return sorted(message.id for message in messages)


GOOD_MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
]


@pytest.mark.parametrize(
    "broken",
    [
        {"SESSION_ARMOR_PROXY_SECRETS": []},
        {"SESSION_ARMOR_PROXY_SECRETS": ["short"]},
        {"SESSION_ARMOR_PROXY_SECRETS": SECRET},
        {"SESSION_ARMOR_PROXY_SECRET_HEADER": None},
        {"SESSION_ARMOR_PROXY_SECRET_HEADER": "Authorization"},
        {"SESSION_ARMOR_PROXY_SECRET_HEADER": "CF-Connecting-IP"},
        {"SESSION_ARMOR_CLIENT_IP_HEADER": None},
    ],
)
def test_django_reports_an_unusable_configuration_at_startup_and_on_a_request(
    broken: dict[str, object],
) -> None:
    with override_settings(MIDDLEWARE=GOOD_MIDDLEWARE, **{**DJANGO, **broken}):
        assert "session_armor.E001" in ids(armor_checks.check_configuration())
        with pytest.raises(SessionConfigurationError):
            get_client_ip(django_request(EDGE, HTTP_CF_CONNECTING_IP="203.0.113.9"))
    with override_settings(MIDDLEWARE=GOOD_MIDDLEWARE, **DJANGO):
        assert ids(armor_checks.check_configuration()) == []


def test_the_deploy_check_asks_for_a_secret_when_a_header_is_believed_from_public_addresses() -> (
    None
):
    header = {"SESSION_ARMOR_CLIENT_IP_HEADER": "CF-Connecting-IP"}
    public = {**header, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["10.0.0.0/8", "173.245.48.0/20"]}
    secret = {"SESSION_ARMOR_PROXY_SECRET_HEADER": HEADER, "SESSION_ARMOR_PROXY_SECRETS": [SECRET]}

    assert "session_armor.W020" in deployment(**public)
    assert "session_armor.W020" not in deployment(**public, **secret)
    # Your own load balancer on a private network shares its addresses with nobody.
    private = {**header, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["10.0.0.0/8", "fd00::/16"]}
    assert "session_armor.W020" not in deployment(**private)
    # A forwarded chain is believed from the same addresses, so it is asked the same.
    chain = {
        "SESSION_ARMOR_TRUSTED_PROXY_DEPTH": 1,
        "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["173.245.48.0/20"],
    }
    assert "session_armor.W020" in deployment(**chain)
    assert "session_armor.W020" not in deployment(**chain, **secret)
    private_chain = {**chain, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["10.0.0.0/8"]}
    assert "session_armor.W020" not in deployment(**private_chain)
    # The address is in audit records too, so the warning does not depend on IP binding.
    assert "session_armor.W020" in deployment(**public, SESSION_ARMOR_BIND_IP=False)
    with override_settings(**{**HARDENED, **chain}):
        (warning,) = [w for w in armor_checks.check_deployment() if w.id == "session_armor.W020"]
    assert warning.msg.startswith("X-Forwarded-For (SESSION_ARMOR_TRUSTED_PROXY_DEPTH)")


@pytest.mark.parametrize(
    ("header", "hidden"),
    [
        # Django hides names that hold AUTH since 5.2.
        ("X-Origin-Auth", django.VERSION >= (5, 2)),
        ("X-Origin-Secret", True),
        ("X-CDN-Token", True),
        ("x-edge-key", True),
        ("X-Origin-Verify", False),
        ("X-From-CDN", False),
        ("Fastly-Client", False),
    ],
)
def test_the_deploy_check_names_a_header_that_error_reports_would_show(
    header: str, hidden: bool
) -> None:
    import sys

    from django.views.debug import ExceptionReporter

    settings = {
        "SESSION_ARMOR_CLIENT_IP_HEADER": "CF-Connecting-IP",
        "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": list(CDN),
        "SESSION_ARMOR_PROXY_SECRET_HEADER": header,
        "SESSION_ARMOR_PROXY_SECRETS": [SECRET],
    }

    assert ("session_armor.W025" in deployment(**settings)) is not hidden

    # The warning says what Django's own error report does with the header.
    meta = "HTTP_" + header.upper().replace("-", "_")
    request = RequestFactory().get("/", REMOTE_ADDR=EDGE, **{meta: SECRET})
    try:
        raise RuntimeError("a view failed")
    except RuntimeError:
        report = ExceptionReporter(request, *sys.exc_info()).get_traceback_text()
    assert (SECRET not in report) is hidden


def test_a_reporter_filter_of_the_projects_own_is_not_second_guessed() -> None:
    settings = {
        "SESSION_ARMOR_CLIENT_IP_HEADER": "CF-Connecting-IP",
        "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": list(CDN),
        "SESSION_ARMOR_PROXY_SECRET_HEADER": "X-Origin-Verify",
        "SESSION_ARMOR_PROXY_SECRETS": [SECRET],
    }

    assert "session_armor.W025" in deployment(**settings)
    for own in ("tests.test_proxy_secret.HidesVerify", "tests.test_proxy_secret.NoPattern"):
        assert "session_armor.W025" not in deployment(
            **settings, DEFAULT_EXCEPTION_REPORTER_FILTER=own
        )
    # Without the header there is nothing to hide.
    assert "session_armor.W025" not in deployment()


def test_secrets_left_unset_by_the_environment_count_as_not_set() -> None:
    for unset in (None, "", (), []):
        assert validate_proxy_secret(None, unset, None) == (None, ())
        assert SessionArmorConfig(state_key=KEY, proxy_secrets=unset).proxy_secrets == ()  # type: ignore[arg-type]
        with override_settings(SESSION_ARMOR_PROXY_SECRETS=unset):
            assert get_client_ip(django_request("203.0.113.9")) == "203.0.113.9"
        # A header with no secret is still a mistake, never a check that is switched off.
        with pytest.raises(ValueError, match="no secret"):
            validate_proxy_secret(HEADER, unset, None)
        with pytest.raises(SessionConfigurationError):
            SessionArmorConfig(
                state_key=KEY,
                trusted_proxy_cidrs=CDN,
                client_ip_header="CF-Connecting-IP",
                proxy_secret_header=HEADER,
                proxy_secrets=unset,  # type: ignore[arg-type]
            )


def test_no_key_is_in_the_configurations_repr() -> None:
    config = SessionArmorConfig(
        state_key="state-" + "a" * 40,
        state_key_fallbacks=("retired-" + "b" * 40,),
        audit_pepper="pepper-" + "c" * 40,
        audit_signing_key="signing-" + "d" * 40,
    )

    text = repr(config)

    for key in ("state-", "retired-", "pepper-", "signing-"):
        assert key not in text
    assert "absolute_timeout=28800" in text


# --- Starlette and Flask ---------------------------------------------------------------------


def test_starlette_passes_the_secret_header_to_the_guard() -> None:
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
    proved = {"cf-connecting-ip": "203.0.113.9", "x-origin-auth": SECRET}

    assert http.post("/login", headers=proved).status_code == 200
    assert http.get("/me", headers=proved).json() == {"status": "trusted"}
    assert http.get("/me", headers={"cf-connecting-ip": "203.0.113.9"}).status_code == 401
    assert http.post("/login", headers=proved).status_code == 200
    twice = [
        ("cf-connecting-ip", "203.0.113.9"),
        ("x-origin-auth", SECRET),
        ("x-origin-auth", SECRET),
    ]
    assert http.get("/me", headers=twice).status_code == 401


def test_flask_passes_the_secret_header_to_the_guard() -> None:
    flask = pytest.importorskip("flask")
    from session_armor.adapters.flask import FlaskSessionArmor

    app = flask.Flask(__name__)
    app.secret_key = "s" * 32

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

    http = app.test_client()
    base = {"REMOTE_ADDR": EDGE}
    proved = {"CF-Connecting-IP": "203.0.113.9", "User-Agent": "A/1", HEADER: SECRET}
    bare = {"CF-Connecting-IP": "203.0.113.9", "User-Agent": "A/1"}

    assert http.post("/login", headers=proved, environ_base=base).status_code == 200
    assert http.get("/me", headers=proved, environ_base=base).get_json() == {"status": "trusted"}
    assert http.get("/me", headers=bare, environ_base=base).status_code == 401
