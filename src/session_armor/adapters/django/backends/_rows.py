"""The engines that keep sessions in Django's session table."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, ClassVar

from django.conf import settings
from django.contrib.sessions.backends.base import UpdateError
from django.db import router, transaction
from django.utils import timezone

from ._names import PREFIX, HashedNames, stored_name

#: Keys as Django makes them, and as most engines that make their own do. There
#: is no "$" in one, so a stored name is never looked up as if it was a key.
_PLAIN_KEY = re.compile(r"[A-Za-z0-9_-]{8,40}")


class HashedRows(HashedNames):
    """Mixed into Django's database engines."""

    model: Any
    get_model_class: ClassVar[Callable[[], Any]]
    #: The key of this session while its row still has it, from before the
    #: engine was changed. ``hash_session_keys`` gives such rows their stored
    #: names. Until then other servers may be looking for them as they are.
    _plain_key: str | None = None

    def _name(self, session_key: str) -> str:
        return session_key if session_key == self._plain_key else super()._name(session_key)

    def _names(self, session_key: str | None = None) -> Sequence[str]:
        names = super()._names(session_key)
        if getattr(settings, "SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS", False) is True:
            key = self.session_key if session_key is None else session_key
            if key and _PLAIN_KEY.fullmatch(key):
                return (*names, key)
        return names

    def _live(self, names: Sequence[str]) -> Any:
        # One query for all of them: between two, a row could be renamed.
        return self.model.objects.filter(session_key__in=names, expire_date__gt=timezone.now())

    def _choose(self, rows: Iterable[Any]) -> Any:
        """The row of this session, if it is one of these."""

        # Databases take some names for equal that are not, such as "A" and "a".
        found = {row.session_key: row for row in rows}
        for name in self._names():
            if name in found:
                self._plain_key = name if name == self.session_key else None
                return found[name]
        self._session_key = None
        return None

    def _get_session_from_db(self) -> Any:
        return self._choose(self._live(self._names()))

    async def _aget_session_from_db(self) -> Any:
        return self._choose([row async for row in self._live(self._names())])

    def create_model_instance(self, data):
        row = super().create_model_instance(data)  # type: ignore[misc]
        row.session_key = self._name(row.session_key)
        return row

    async def acreate_model_instance(self, data):
        row = await super().acreate_model_instance(data)  # type: ignore[misc]
        row.session_key = self._name(row.session_key)
        return row

    def _was_renamed(self) -> bool:
        """After no row had the name of this session: whether it can have been
        given its stored name since this request read it."""

        plain_key, self._plain_key = self._plain_key, None
        return plain_key is not None

    def save(self, must_create=False):
        try:
            super().save(must_create)
        except UpdateError:
            if not self._was_renamed():
                raise
            super().save(must_create)

    async def asave(self, must_create=False):
        try:
            await super().asave(must_create)
        except UpdateError:
            if not self._was_renamed():
                raise
            await super().asave(must_create)

    def stored_under(self, name: str) -> Mapping[str, object] | None:
        row = self.model.objects.filter(session_key=name).first()
        return None if row is None else self.decode(row.session_data)

    @classmethod
    def hash_plain_keys(cls, batch_size: int = 500) -> int:
        """Give every row that still has its session's key the stored name.

        Returns how many. The sessions go on. Safe to run again, and while
        requests are served.
        """

        model = cls.get_model_class()
        using = router.db_for_write(model)
        rows = model.objects.using(using)
        plain = rows.exclude(session_key__startswith=PREFIX).order_by("session_key")
        changed, last = 0, ""
        while True:
            batch = plain.filter(session_key__gt=last).values_list("session_key", flat=True)
            keys = list(batch[:batch_size])
            if not keys:
                return changed
            last = keys[-1]
            names = {key: stored_name(key) for key in keys}
            with transaction.atomic(using=using):
                stored = rows.filter(session_key__in=list(names.values()))
                taken = set(stored.values_list("session_key", flat=True))
                for key, name in names.items():
                    row = rows.filter(session_key=key)
                    if name in taken:
                        # From a backup that was loaded over the table, say.
                        row.delete()
                    else:
                        changed += row.update(session_key=name)
            cls._forget_plain(keys)

    @classmethod
    def _forget_plain(cls, keys: Sequence[str]) -> None:
        """The rows that had these keys have their stored names now."""
