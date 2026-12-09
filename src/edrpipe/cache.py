"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Store in front of the index it is bound to, keyed by the value the caller
    looked up.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Cached counters, or ``None`` when the value is absent.  One ``query_ops``
    unit per call plus ``cache_hits`` / ``cache_misses``.

``store(family, value, stat, meter=None) -> None``
    Keeps the counters handed in for later reads.

``peek(family, value) -> dict | None``
    Reads without touching counters or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current residents in the order they were stored.

``dump() -> bytes``
    Encoding of the residents in that same order.

The store is keyed by the looked-up value because a value is what a caller
reaches for; the family travels along inside the entry so the listing can still
name it.  Entries are handed out exactly as they were stored, which keeps a
repeat read free of copies.
"""

from __future__ import annotations

import json

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"EDC1"


class Cache:
    """Front store of per-key counters."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(1, int(capacity))
        self._items = {}

    def lookup(self, family, value, meter=None):
        bump(meter, "query_ops")
        slot = self._items.get(value)
        if slot is None:
            bump(meter, "cache_misses")
            return None
        bump(meter, "cache_hits")
        return slot["stat"]

    def store(self, family, value, stat, meter=None):
        self._items[value] = {"family": family, "stat": stat}

    def peek(self, family, value):
        slot = self._items.get(value)
        return None if slot is None else slot["stat"]

    def clear(self):
        self._items.clear()

    def entries(self):
        return [(slot["family"], value, slot["stat"]["n"], slot["stat"]["f"])
                for value, slot in self._items.items()]

    def dump(self, meter=None):
        payload = [list(row) for row in self.entries()]
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")
