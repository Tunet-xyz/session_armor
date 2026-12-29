"""Django's database session engine, with a hash in place of the session key."""

from django.contrib.sessions.backends.db import SessionStore as DjangoSessionStore

from ._rows import HashedRows


# Django signs the stored data with a salt that has the name of the class. With
# the same name, rows written by its own engine can still be read, and
# Session.get_decoded() can read the rows this one writes.
class SessionStore(HashedRows, DjangoSessionStore):
    """Keep sessions in Django's table, each under a hash of its key."""
