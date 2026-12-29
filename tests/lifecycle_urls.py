"""URLs of a site whose sessions begin and end in every way a view can do that.

With ``?then=`` a view does its work and then goes wrong: ``fail`` answers 500,
``crash`` raises, and ``undo`` rolls the view's own transaction back and answers
as if nothing had happened.
"""

import functools
import time

from django.contrib.auth import get_user_model, login, logout
from django.db import transaction
from django.http import HttpResponse, JsonResponse
from django.urls import path

from session_armor.adapters.django import SessionSecurityMiddleware, sessions
from session_armor.identity_provider import ProviderSession, ProviderSessionEnded
from session_armor.registry import SessionLimitExceeded

BACKEND = "django.contrib.auth.backends.ModelBackend"
ISSUER = "https://id.example"


class ExemptingMiddleware(SessionSecurityMiddleware):
    exempt_paths = ("/open/",)


def reading_middleware(get_response):
    """One that reads the session before SessionArmor's has its turn."""

    def middleware(request):
        request.session.get("theme")
        return get_response(request)

    return middleware


class _Undo(Exception):
    pass


def may_go_wrong(view):
    @functools.wraps(view)
    def run(request, **found):
        then = request.GET.get("then")
        if then == "undo":
            try:
                with transaction.atomic():
                    view(request, **found)
                    raise _Undo
            except _Undo:
                return HttpResponse("taken back")
        response = view(request, **found)
        if then == "crash":
            raise RuntimeError("a fault in the view")
        if then == "fail":
            return HttpResponse("The answer could not be made.", status=500)
        return response

    return run


def find(username):
    return get_user_model().objects.get(username=username)


@may_go_wrong
def sign_in(request, username):
    """``login()``: the ``establish_on_login`` receiver binds the session."""

    login(request, find(username), backend=BACKEND)
    return HttpResponse("signed in")


@may_go_wrong
def sign_in_twice(request, username):
    """As a login page does that knows how the user signed in."""

    login(request, find(username), backend=BACKEND)
    sessions.establish(request, authentication_methods=["pwd"])
    return HttpResponse("signed in")


@may_go_wrong
def sign_in_from_provider(request, username):
    login(request, find(username), backend=BACKEND)
    try:
        provider = ProviderSession(ISSUER, f"{username} there", time.time())
        sessions.establish(request, provider=provider)
    except ProviderSessionEnded:
        logout(request)
        return HttpResponse("Sign in again.", status=409)
    return HttpResponse("signed in")


def sign_in_within_limits(request, username):
    login(request, find(username), backend=BACKEND)
    try:
        sessions.establish(request)
    except SessionLimitExceeded:
        logout(request)
        return HttpResponse("Too many sessions.", status=409)
    return HttpResponse("signed in")


@may_go_wrong
def sign_in_and_out(request, username):
    login(request, find(username), backend=BACKEND)
    logout(request)
    return HttpResponse("signed out")


@may_go_wrong
def sign_out(request):
    logout(request)
    return HttpResponse("signed out")


@may_go_wrong
def drop(request):
    """The session is cleared, and nobody is told that the user signed out."""

    request.session.flush()
    return HttpResponse("cleared")


@may_go_wrong
def empty(request):
    request.session.clear()
    return HttpResponse("cleared")


@may_go_wrong
def login_as(request, username):
    with sessions.impersonate(request, find(username), reason="ticket 4711"):
        login(request, find(username), backend=BACKEND)
    return HttpResponse("as " + username)


@may_go_wrong
def login_as_somebody_else(request, username):
    """A fault in the block: SessionArmor ends the session it leaves behind."""

    with sessions.impersonate(request, find(username), reason="ticket 4711"):
        logout(request)
    return HttpResponse("never")


@may_go_wrong
def forget_the_actor(request):
    """An application that tidies up a session too well."""

    for key in ("_sa_imp", "_sa_imp_mac"):
        request.session.pop(key, None)
    return HttpResponse("tidy")


@may_go_wrong
def back(request):
    actor = get_user_model().objects.get(pk=sessions.impersonator(request))
    with sessions.end_impersonation(request, actor):
        login(request, actor, backend=BACKEND)
    return HttpResponse("back")


@may_go_wrong
def end_one(request):
    """The one that was used least recently, which can be this one."""

    stalest = sessions.session_records(request)[-1]
    return HttpResponse(str(sessions.end_session(request, stalest.session_identifier)))


@may_go_wrong
def end_others(request):
    return HttpResponse(str(sessions.end_other_sessions(request)))


@may_go_wrong
def end_all(request):
    count = sessions.end_all_sessions(request.user)
    logout(request)
    return HttpResponse(str(count))


@may_go_wrong
def change_password(request):
    return HttpResponse(str(sessions.credential_changed(request)))


@may_go_wrong
def provider_ends(request, username):
    """As the view for a provider's signals does once it has verified one that
    names a user of this site."""

    return HttpResponse(str(sessions.end_provider_sessions(ISSUER, users=[find(username)])))


@may_go_wrong
def provider_ends_its_own(request, username):
    """One that names a user of the provider."""

    subject = f"{username} there"
    return HttpResponse(str(sessions.end_provider_sessions(ISSUER, subject=subject)))


def me(request):
    evidence = request.session_assurance
    return JsonResponse(
        {
            "user": request.user.get_username() or None,
            "session": evidence.session_identifier,
            "impersonator": evidence.impersonator,
            "reason": evidence.reason,
        }
    )


urlpatterns = [
    path("sign-in/<str:username>/", sign_in),
    path("sign-in-twice/<str:username>/", sign_in_twice),
    path("sign-in-from-provider/<str:username>/", sign_in_from_provider),
    path("sign-in-within-limits/<str:username>/", sign_in_within_limits),
    path("sign-in-and-out/<str:username>/", sign_in_and_out),
    path("sign-out/", sign_out),
    path("drop/", drop),
    path("empty/", empty),
    path("login-as/<str:username>/", login_as),
    path("login-as-somebody-else/<str:username>/", login_as_somebody_else),
    path("forget-the-actor/", forget_the_actor),
    path("back/", back),
    path("end-one/", end_one),
    path("end-others/", end_others),
    path("end-all/", end_all),
    path("change-password/", change_password),
    path("provider-ends/<str:username>/", provider_ends),
    path("provider-ends-its-own/<str:username>/", provider_ends_its_own),
    path("me/", me),
    path("open/sign-in/<str:username>/", sign_in),
    path("open/sign-out/", sign_out),
    path("open/drop/", drop),
    path("open/me/", me),
]
