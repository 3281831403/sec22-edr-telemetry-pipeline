"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Store in front of the index it is bound to, keyed by the value the caller
    looked up.  At most ``capacity`` residents are kept; once the store is full
    the oldest resident is evicted before a new key is admitted (FIFO).  A
    non-positive capacity is treated as one slot, so even a degenerate cache
    always holds exactly the last key.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    One ``query_ops`` unit per call plus ``cache_hits`` / ``cache_misses``.  On
    a hit the counters are re-read from the bound index and an ``index_probes``
    unit is charged, so a resident can never hand back stale counters after the
    index grows.  On a miss the key is admitted and populated the same way;
    ``None`` is returned only when the index itself has never seen the key.

``store(family, value, stat, meter=None) -> None``
    Keeps the counters handed in for later reads.

``peek(family, value) -> dict | None``
    Reads without touching counters or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current residents from oldest to newest.

``dump() -> bytes`` / ``Cache.load(data, index) -> Cache``
    Order-independent encoding of the residents.
"""

from __future__ import annotations

from . import codec
from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"EDC1"
CELL_MAGIC = b"EDC2"


class Cache:
    """Bounded front store of per-key counters, kept consistent with the index."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(1, int(capacity))
        self._items = {}
        self._order = []

    def _admit(self, family, value, meter):
        """Populate (or refresh) one key from the index and bound the footprint."""
        bump(meter, "index_probes")
        stat = self._index.examine(family, value)
        if value in self._items:
            self._items[value] = {"family": family, "stat": stat}
            return stat
        if len(self._order) >= self._capacity:
            oldest = self._order.pop(0)
            self._items.pop(oldest, None)
        self._order.append(value)
        self._items[value] = {"family": family, "stat": stat}
        return stat

    def lookup(self, family, value, meter=None):
        bump(meter, "query_ops")
        if value in self._items:
            bump(meter, "cache_hits")
            slot = self._items[value]
            slot["stat"] = self._admit(family, value, meter)
            return slot["stat"]
        bump(meter, "cache_misses")
        if self._index.examine(family, value)["n"] == 0:
            return None
        return self._admit(family, value, meter)

    def store(self, family, value, stat, meter=None):
        if value in self._items:
            self._items[value] = {"family": family, "stat": stat}
            return
        if len(self._order) >= self._capacity:
            oldest = self._order.pop(0)
            self._items.pop(oldest, None)
        self._order.append(value)
        self._items[value] = {"family": family, "stat": stat}

    def peek(self, family, value):
        slot = self._items.get(value)
        return None if slot is None else slot["stat"]

    def clear(self):
        self._items.clear()
        self._order.clear()

    def entries(self):
        return [(self._items[value]["family"], value,
                 self._items[value]["stat"]["n"], self._items[value]["stat"]["f"])
                for value in self._order]

    def cell_records(self):
        """Residents with their FIFO position, ``(order, family, value, n, f)``."""
        return [(position, slot["family"], value, int(slot["stat"]["n"]),
                 int(slot["stat"]["f"]))
                for position, value in enumerate(self._order)
                for slot in (self._items[value],)]

    def key_records(self):
        """Residents as ``(family, value, n, f, order)`` for the shared snapshot."""
        return [(slot["family"], value, slot["stat"]["n"], slot["stat"]["f"],
                 position)
                for position, value in enumerate(self._order)
                for slot in (self._items[value],)]

    def load_key_records(self, records):
        """Rebuild residents from ``(order, family, value)`` via the index."""
        self.clear()
        for position, family, value in sorted(records):
            self._order.append(value)
            self._items[value] = {"family": family,
                                  "stat": self._index.examine(family, value)}

    def load_records(self, records):
        """Populate residents from decoded standalone records (FIFO order kept)."""
        self.clear()
        for position, family, value, n, f in sorted(records):
            self._order.append(value)
            self._items[value] = {"family": family,
                                  "stat": {"n": int(n), "f": int(f)}}

    def dump(self, meter=None):
        block = [(self._items[value]["family"], value,
                  self._items[value]["stat"]["n"], self._items[value]["stat"]["f"])
                 for value in self._order]
        return HEADER + codec.encode_block(CELL_MAGIC, block)

    @classmethod
    def load(cls, data, index, capacity=DEFAULT_CAPACITY):
        if not data.startswith(HEADER):
            raise ValueError("bad cache header")
        magic, records = codec.decode_block(data[len(HEADER):])
        if magic != CELL_MAGIC:
            raise ValueError("bad cache cell block")
        instance = cls(index, capacity)
        for family, value, n, f in records:
            instance.store(family, value, {"n": int(n), "f": int(f)})
        return instance
