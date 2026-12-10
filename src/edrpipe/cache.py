"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Bounded least-recently-used store in front of the index it is bound to.  A
    stored entry is only valid while the index has not moved on; once the index
    grows, the older entries must not be served again.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Cached counters, or ``None`` when the entry is absent or no longer current.
    One ``query_ops`` unit per call plus ``cache_hits`` / ``cache_misses``.

``store(family, value, stat, meter=None) -> None``
    Puts a private copy of ``stat`` under ``(family, value)`` and drops the
    least recently used resident once the store is over capacity.

``peek(family, value) -> dict | None``
    Reads without touching counters, recency or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current residents in sorted key order, so the listing does not depend on
    the order in which keys were read.

``dump() -> bytes``
    Deterministic encoding of the residents in that same order.
"""

from __future__ import annotations

from collections import OrderedDict

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"EDC2"
FAMILIES = ('host', 'os', 'signature', 'action', 'band')


def _put_varint(out, number):
    while True:
        chunk = number & 0x7F
        number >>= 7
        if number:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            return


class Cache:
    """Version-stamped LRU store of per-key counters."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(1, int(capacity))
        self._items = OrderedDict()

    def _stamp(self):
        return int(getattr(self._index, "version", 0))

    def lookup(self, family, value, meter=None):
        bump(meter, "query_ops")
        key = (family, value)
        item = self._items.get(key)
        if item is None or item[0] != self._stamp():
            bump(meter, "cache_misses")
            if item is not None:
                del self._items[key]
            return None
        bump(meter, "cache_hits")
        self._items.move_to_end(key)
        return {"n": item[1]["n"], "f": item[1]["f"]}

    def store(self, family, value, stat, meter=None):
        key = (family, value)
        self._items[key] = (self._stamp(), {"n": int(stat["n"]), "f": int(stat["f"])})
        self._items.move_to_end(key)
        while len(self._items) > self._capacity:
            self._items.popitem(last=False)

    def peek(self, family, value):
        item = self._items.get((family, value))
        if item is None or item[0] != self._stamp():
            return None
        return {"n": item[1]["n"], "f": item[1]["f"]}

    def clear(self):
        self._items.clear()

    def entries(self):
        stamp = self._stamp()
        return [(family, value, item[1]["n"], item[1]["f"])
                for (family, value), item in sorted(self._items.items())
                if item[0] == stamp]

    def dump(self, meter=None):
        out = bytearray(HEADER)
        rows = self.entries()
        _put_varint(out, len(rows))
        for family, value, n, f in rows:
            raw = value.encode("utf-8")
            out.append(FAMILIES.index(family))
            _put_varint(out, len(raw))
            out.extend(raw)
            _put_varint(out, n)
            _put_varint(out, f)
        return bytes(out)
