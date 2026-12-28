"""URLs for the allauth bridge's end-to-end tests."""

from django.http import JsonResponse
from django.urls import include, path


def evidence(request):
    assurance = request.session_assurance
    return JsonResponse(
        {
            "status": assurance.status.value,
            "methods": list(assurance.authentication_methods),
            "times": dict(assurance.authentication),
        }
    )


urlpatterns = [
    path("accounts/", include("allauth.urls")),
    path("evidence/", evidence),
]
