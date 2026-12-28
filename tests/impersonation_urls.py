"""URLs for the end-to-end impersonation test: Django's own login, a real session store."""

from django.contrib.auth import get_user_model, login, logout
from django.http import HttpResponse, HttpResponseForbidden, JsonResponse
from django.urls import path

from session_armor.adapters.django import sessions
from session_armor.adapters.django.decorators import require_trusted_session

BACKEND = "django.contrib.auth.backends.ModelBackend"


def evidence(request):
    assurance = request.session_assurance
    return JsonResponse(
        {
            "user": request.user.get_username(),
            "status": assurance.status.value,
            "reason": assurance.reason,
            "impersonator": assurance.impersonator,
            "methods": list(assurance.authentication_methods),
            "established_at": assurance.established_at,
        }
    )


def login_as(request, username):
    if not request.user.is_staff:  # the application's own authorization
        return HttpResponseForbidden()
    customer = get_user_model().objects.get(username=username)
    with sessions.impersonate(request, customer, reason=request.POST["reason"]):
        login(request, customer, backend=BACKEND)
    return HttpResponse("as " + username)


def back(request):
    actor = get_user_model().objects.get(pk=sessions.impersonator(request))
    with sessions.end_impersonation(request, actor):
        login(request, actor, backend=BACKEND)
    return HttpResponse("back")


def relogin(request):
    """What a view does that signs the current user in again, as after a password change."""

    login(request, request.user, backend=BACKEND)
    return HttpResponse("signed in again")


def change_password_and_relogin(request):
    """A password change that signs the user in again: Django flushes the session first."""

    user = request.user
    user.set_password("a-new-password-1")
    user.save()
    login(request, user, backend=BACKEND)
    return HttpResponse("changed")


def login_someone_else(request, username):
    """A sign-in as another user, on whatever session the request came with."""

    login(request, get_user_model().objects.get(username=username), backend=BACKEND)
    return HttpResponse("signed in as " + username)


def sign_out(request):
    logout(request)
    return HttpResponse("signed out")


def login_as_after_logout(request, username):
    customer = get_user_model().objects.get(username=username)
    with sessions.impersonate(request, customer, reason="ticket 4711"):
        logout(request)
        login(request, customer, backend=BACKEND)
    return HttpResponse("as " + username)


def login_as_caught(request, username):
    """A view that answers a failed switch itself instead of letting it become a 500."""

    customer = get_user_model().objects.get(username=username)
    try:
        with sessions.impersonate(request, customer, reason="ticket 4711"):
            login(request, customer, backend=BACKEND)
    except Exception as error:
        return JsonResponse(
            {
                "error": type(error).__name__,
                "authenticated": request.user.is_authenticated,
                "assurance": request.session_assurance.reason,
            }
        )
    return HttpResponse("as " + username)


@require_trusted_session(max_age=300)
def change_password(request):
    return HttpResponse("changed")


urlpatterns = [
    path("evidence/", evidence),
    path("login-as/<str:username>/", login_as),
    path("back/", back),
    path("relogin/", relogin),
    path("sign-out/", sign_out),
    path("change-password-and-relogin/", change_password_and_relogin),
    path("login-someone-else/<str:username>/", login_someone_else),
    path("login-as-after-logout/<str:username>/", login_as_after_logout),
    path("login-as-caught/<str:username>/", login_as_caught),
    path("change-password/", change_password),
]
