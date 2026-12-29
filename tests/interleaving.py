"""Run operations side by side, in every order their registry calls can take.

Two requests of one session, or a request and a changed password, meet at the
session registry: each is a sequence of registry calls, and any order of the
two sequences can happen. ``every_order`` runs a scenario once for each order,
so a race is found by looking at all of them and not by waiting for one.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Sequence

from session_armor.registry import InMemorySessionRegistry

_PATIENCE = 60  # seconds: a schedule that hangs fails instead of blocking the suite
# The orders multiply with every call. A scenario past this is too wide: do
# what comes before the race while preparing the run, not in an operation.
_MOST_ORDERS = 3_000


class SteppedRegistry(InMemorySessionRegistry):
    """An in-memory registry whose calls wait for their turn while a schedule runs."""

    schedule: _Schedule | None = None

    def _turn(self) -> None:
        if self.schedule is not None:
            self.schedule.turn()

    def add(self, record):
        self._turn()
        return super().add(record)

    def get(self, subject, session_identifier):
        self._turn()
        return super().get(subject, session_identifier)

    def touch(self, subject, session_identifier, seen_at):
        self._turn()
        return super().touch(subject, session_identifier, seen_at)

    def remove(self, subject, session_identifier):
        self._turn()
        return super().remove(subject, session_identifier)

    def records(self, subject):
        self._turn()
        return super().records(subject)

    def provider_records(self, key):
        self._turn()
        return super().provider_records(key)


class _Schedule:
    """One run: at every registry call, ``choices`` says whose call goes next."""

    def __init__(self, choices: Sequence[int]) -> None:
        self._choices = choices
        self.taken: list[int] = []
        self.width: list[int] = []
        self._changed = threading.Condition()
        self._names: dict[int, int] = {}
        self._waiting: set[int] = set()
        self._running = 0
        self._next: int | None = None

    def turn(self) -> None:
        me = self._names.get(threading.get_ident())
        if me is None:
            return  # called by the test itself, before or after the run
        with self._changed:
            self._running -= 1
            self._waiting.add(me)
            self._changed.notify_all()
            if not self._changed.wait_for(lambda: self._next == me, _PATIENCE):
                raise TimeoutError("a registry call never got its turn")
            self._next = None
            self._waiting.discard(me)
            self._running += 1

    def run(self, operations: Sequence[Callable[[], object]]) -> list[object]:
        results: list[object] = [None] * len(operations)

        def work(index: int) -> None:
            with self._changed:
                self._names[threading.get_ident()] = index
            try:
                results[index] = operations[index]()
            except Exception as error:
                results[index] = error
            with self._changed:
                self._running -= 1
                self._changed.notify_all()

        threads = [
            threading.Thread(target=work, args=(index,), daemon=True)
            for index in range(len(operations))
        ]
        self._running = len(threads)
        for thread in threads:
            thread.start()
        while True:
            with self._changed:
                if not self._changed.wait_for(
                    lambda: not self._running and self._next is None, _PATIENCE
                ):
                    raise TimeoutError("an operation neither ended nor called the registry")
                if not self._waiting:
                    break
                ready = sorted(self._waiting)
                step = len(self.taken)
                choice = self._choices[step] if step < len(self._choices) else 0
                self.taken.append(choice)
                self.width.append(len(ready))
                self._next = ready[choice]
                self._changed.notify_all()
        for thread in threads:
            thread.join(_PATIENCE)
        return results


Scenario = Callable[
    [SteppedRegistry], tuple[Sequence[Callable[[], object]], Callable[[list[object]], None]]
]


def every_order(scenario: Scenario) -> int:
    """Run ``scenario`` in every order. Returns how many there were.

    ``scenario(registry)`` prepares one run and returns the operations and a
    check, which gets what each operation returned or raised.
    """

    logging.disable(logging.CRITICAL)  # thousands of audit events nobody reads
    try:
        return _every_order(scenario)
    finally:
        logging.disable(logging.NOTSET)


def _every_order(scenario: Scenario) -> int:
    choices: list[int] = []
    orders = 0
    while True:
        registry = SteppedRegistry()
        operations, check = scenario(registry)
        schedule = _Schedule(choices)
        registry.schedule = schedule
        results = schedule.run(operations)
        registry.schedule = None
        orders += 1
        try:
            check(results)
        except AssertionError as error:
            raise AssertionError(f"in the order {schedule.taken}: {error}") from error
        taken, width = schedule.taken, schedule.width
        while taken and taken[-1] + 1 >= width[-1]:
            taken.pop()
            width.pop()
        if not taken:
            return orders
        if orders == _MOST_ORDERS:
            raise RuntimeError(f"the scenario has more than {_MOST_ORDERS} orders")
        choices = [*taken[:-1], taken[-1] + 1]
