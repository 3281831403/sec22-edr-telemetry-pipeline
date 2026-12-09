"""Attribute counters over the accepted endpoint telemetry rows.

Contract
--------
``FAMILIES``
    Ordered tuple of the five attribute families: ``(host, os, signature,
    action, "band")``.

``band_of(risk) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters, one ``index_ops`` unit per
    family, so five units for a row.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and positive counts for one key, ``{"n": 0, "f": 0}`` when the key
    was never seen.

``Index.prior() -> float``
    The smoothed positive rate learned from the folded labels.

``Index.entries() -> int`` and ``Index.keys() -> [(family, value), ...]``
    Current footprint of the counters, in sorted, order-independent form.

``Index.cell_records() -> [(family, value, n, f), ...]``
    Every counter cell, sorted for deterministic serialisation.

``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Standalone order-independent encoding of the counters.

Only counters are retained: the accepted rows are fully summarised by their
five family cells, so no raw rows have to ride along in a snapshot.  Every cell
is sorted on the way out, which makes two folds of the same batch byte-equal no
matter what order the rows arrived in.
"""

from __future__ import annotations

import struct

from . import codec
from .ingest import bump

FAMILIES = ('host', 'os', 'signature', 'action', 'band')
FIELD = {"host": "host", "os": "os", "signature": "signature", "action": "action"}
CONF_BANDS = (40, 70, 90)
HEADER = b"EDX1"
CELL_MAGIC = b"EDX2"
PRIOR_ALPHA = 2.0


def band_of(value):
    """Bucket the risk reading into one of ``g0``..``g3``."""
    for position, edge in enumerate(CONF_BANDS):
        if value < edge:
            return "g" + str(position)
    return "g3"


def key_of(family, record):
    """Value of ``family`` for a canonical record."""
    if family == "band":
        return band_of(record["risk"])
    return record[FIELD[family]]


class Index:
    """Counters keyed by ``(family, value)``; ``n`` sightings, ``f`` positives."""

    def __init__(self):
        self._stats = {}
        self._total = 0
        self._positives = 0

    def add(self, record, meter=None):
        label = record.get("compromised")
        if not isinstance(label, int) or isinstance(label, bool):
            label = 0
        self._total += 1
        self._positives += label
        for family in FAMILIES:
            bump(meter, "index_ops")
            value = key_of(family, record)
            cell = self._stats.get((family, value))
            if cell is None:
                cell = [0, 0]
                self._stats[(family, value)] = cell
            cell[0] += 1
            cell[1] += label

    def examine(self, family, value, meter=None):
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def prior(self):
        return (self._positives + PRIOR_ALPHA) / (self._total + 2 * PRIOR_ALPHA)

    def entries(self):
        return len(self._stats)

    def keys(self):
        return sorted(self._stats)

    def totals(self):
        return self._total, self._positives

    def cell_records(self):
        return [(family, value, int(cell[0]), int(cell[1]))
                for (family, value), cell in sorted(self._stats.items())]

    def load_records(self, records, total, positives):
        """Populate the counters from decoded snapshot records."""
        self._stats = {(family, value): [int(n), int(f)]
                       for family, value, n, f in records}
        self._total = int(total)
        self._positives = int(positives)

    def dump(self, meter=None):
        return (HEADER + struct.pack(">II", self._total, self._positives)
                + codec.encode_block(CELL_MAGIC, self.cell_records()))

    @classmethod
    def load(cls, data):
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        offset = len(HEADER)
        total, positives = struct.unpack(">II", data[offset:offset + 8])
        offset += 8
        magic, records = codec.decode_block(data[offset:])
        if magic != CELL_MAGIC:
            raise ValueError("bad index cell block")
        instance = cls()
        instance.load_records(records, total, positives)
        return instance
