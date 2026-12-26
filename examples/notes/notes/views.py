from access_gate import Resource
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods, require_POST

from .models import Note
from .policies import authorizer


def note_resource(request, note_id: int) -> Resource:
    """Load the note a request is about and describe it to AccessGate."""

    note = get_object_or_404(Note, pk=note_id)
    return Resource("note", str(note.pk), attributes={"owner_id": str(note.owner_id)})


@login_required
@require_http_methods(["GET", "POST"])
def note_list(request):
    if request.method == "POST":
        # check() returns the decision; require() below refuses for you.
        if not authorizer.check(request, "note.create").allowed:
            return JsonResponse({"error": "forbidden"}, status=403)
        Note.objects.create(owner=request.user, title=request.POST.get("title", "")[:200])
        return redirect("note-list")
    if not authorizer.check(request, "note.list").allowed:
        return JsonResponse({"error": "forbidden"}, status=403)
    return render(request, "notes/list.html", {"notes": Note.objects.filter(owner=request.user)})


@login_required
@authorizer.require("note.read", resource_resolver=note_resource)
def note_detail(request, note_id: int):
    note = get_object_or_404(Note, pk=note_id)
    return JsonResponse({"id": note.pk, "title": note.title})


@login_required
@require_POST
@authorizer.require("note.delete", resource_resolver=note_resource)
def note_delete(request, note_id: int):
    get_object_or_404(Note, pk=note_id).delete()
    return redirect("note-list")
