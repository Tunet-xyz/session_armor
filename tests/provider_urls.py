"""URLs of a site that signs users in through an identity provider, and hears from it."""

import json

from django.contrib.auth import get_user_model, login
from django.http import JsonResponse
from django.urls import path

from session_armor.adapters.django import sessions, signal_view
from session_armor.identity_provider import (
    BackChannelLogout,
    GlobalTokenRevocation,
    ProviderSession,
    ProviderSessionEnded,
)

from .provider_tokens import Provider

ISSUER, CLIENT = "https://idp.example.com/realms/acme", "the-client"
REVOCATION = "https://app.example.com/revoke/"
provider = Provider()
heard = []


def callback(request):
    """Where an OpenID Connect library has just verified an ID token."""

    claims = json.loads(request.body)
    user = get_user_model().objects.get(username=claims.pop("user"))
    login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    try:
        sessions.establish(
            request, user, provider=ProviderSession.from_id_token(claims) if claims else None
        )
    except ProviderSessionEnded:
        request.session.flush()
        return JsonResponse({"error": "signed out"}, status=403)
    return JsonResponse({"key": request.session.session_key})


def evidence(request):
    return JsonResponse(
        {
            "user": request.user.get_username(),
            "status": request.session_assurance.status.value,
        }
    )


def find_users(identifier):
    if identifier["format"] == "email":
        return get_user_model().objects.filter(email=identifier["email"])
    return None


logout = BackChannelLogout(
    sessions, issuer=ISSUER, audience=CLIENT, verify=provider.verify, on_signal=heard.append
)
revocation = GlobalTokenRevocation(
    sessions,
    issuer=ISSUER,
    audience=REVOCATION,
    verify=provider.verify,
    find_users=find_users,
    on_signal=heard.append,
)


def for_tenant(request, tenant):
    """The receiver of a customer's own provider."""

    return logout if tenant == "acme" else None


urlpatterns = [
    path("callback/", callback),
    path("evidence/", evidence),
    path("logout/", signal_view(logout)),
    path("revoke/", signal_view(revocation)),
    path("<str:tenant>/logout/", signal_view(for_tenant)),
]
