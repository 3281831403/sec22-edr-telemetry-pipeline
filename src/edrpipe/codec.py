"""Compact order-independent binary codec for the model snapshot.

A snapshot is one shared string dictionary followed by two sorted record blocks
(index cells, then cache residents).  Values that repeat across the blocks -
the 54 family values appear in both - are therefore stored exactly once, and
sorting every block on its text keys makes the bytes independent of the order
rows arrived in.

References are single bytes.  The dictionary holds every non-host value and
the five family names (always well under 128 entries); host values follow the
fixed ``hNNN.host`` naming and are encoded directly as their numeric id with
the high bit set, so none of the 36 host strings ever enter the dictionary.
Cache records carry their FIFO position but no counters: on reload the
counters are rebuilt from the index cells, so the two blocks can never
disagree.

All multi-byte integers are big-endian unsigned.

::

    magic EDP2 (4 bytes)
    total, positives              u32, u32   (folded row totals)
    dict size                     u8
    dict entries:                 u8 length + utf-8 bytes
    index record count            u16
    index records:                u8 family-ref, u8 value-ref, u32 n, u32 f
    cache record count            u16
    cache records:                u8 order, u8 family-ref, u8 value-ref
"""

from __future__ import annotations

import struct

MAGIC = b"EDP2"
HOST_PREFIX = "h"
HOST_SUFFIX = ".host"
HOST_MARK = 0x80
MAX_DICT = HOST_MARK - 1


def host_id(value):
    """Numeric id of a canonical ``hNNN.host`` value, or ``None`` for others."""
    if (len(value) == 9 and value[0] == HOST_PREFIX
            and value.endswith(HOST_SUFFIX) and value[1:6].isdigit()):
        return int(value[1:6])
    return None


def host_value(identifier):
    return "%s%03d%s" % (HOST_PREFIX, identifier, HOST_SUFFIX)


class Encoder:
    """Accumulates records against one shared string dictionary."""

    def __init__(self):
        self._strings = []
        self._ids = {}

    def intern(self, text):
        token = text.encode("utf-8")
        index = self._ids.get(token)
        if index is None:
            index = len(self._strings)
            if index >= MAX_DICT:
                raise ValueError("snapshot dictionary overflow")
            self._ids[token] = index
            self._strings.append(token)
        return index

    def _ref(self, family, value):
        """One-byte reference: host numeric id with the high bit, else a dict id."""
        if family == "host":
            identifier = host_id(value)
            if identifier is not None:
                return HOST_MARK | identifier
        return self.intern(value)

    def build(self, total, positives, index_records, cache_records):
        index_records = sorted(index_records, key=lambda row: (row[0], row[1]))
        cache_records = sorted(cache_records, key=lambda row: (row[0], row[1]))

        index_ids = [(self.intern(family), self._ref(family, value),
                      int(n), int(f))
                     for family, value, n, f in index_records]
        cache_ids = sorted(
            (int(position), self.intern(family), self._ref(family, value))
            for family, value, n, f, position in cache_records)

        out = [MAGIC, struct.pack(">II", int(total), int(positives)),
               struct.pack(">B", len(self._strings))]
        for token in self._strings:
            out.append(struct.pack(">B", len(token)))
            out.append(token)

        out.append(struct.pack(">H", len(index_ids)))
        for family_id, value_id, n, f in index_ids:
            out.append(struct.pack(">BBII", family_id, value_id, n, f))

        out.append(struct.pack(">H", len(cache_ids)))
        for position, family_id, value_id in cache_ids:
            out.append(struct.pack(">BBB", position, family_id, value_id))
        return b"".join(out)


def _resolve(strings, value_id):
    if value_id & HOST_MARK:
        return host_value(value_id & (HOST_MARK - 1))
    return strings[value_id]


def decode(data):
    """Inverse of :meth:`Encoder.build`; returns the decoded model pieces."""
    offset = 0

    def take(size):
        nonlocal offset
        chunk = data[offset:offset + size]
        if len(chunk) != size:
            raise ValueError("truncated edr snapshot")
        offset += size
        return chunk

    magic = take(4)
    if magic != MAGIC:
        raise ValueError("bad snapshot magic")
    total, positives = struct.unpack(">II", take(8))
    dict_size = struct.unpack(">B", take(1))[0]
    strings = []
    for _ in range(dict_size):
        length = struct.unpack(">B", take(1))[0]
        strings.append(take(length).decode("utf-8"))

    index_count = struct.unpack(">H", take(2))[0]
    index_records = []
    for _ in range(index_count):
        family_id, value_id, n, f = struct.unpack(">BBII", take(10))
        index_records.append((strings[family_id], _resolve(strings, value_id),
                              n, f))

    cache_count = struct.unpack(">H", take(2))[0]
    cache_records = []
    for _ in range(cache_count):
        position, family_id, value_id = struct.unpack(">BBB", take(3))
        cache_records.append((strings[family_id],
                              _resolve(strings, value_id), position))
    return {
        "total": total,
        "positives": positives,
        "index": index_records,
        "cache": cache_records,
    }


def encode_block(magic, records):
    """Encode one standalone ``[(family, value, n, f), ...]`` block."""
    encoder = Encoder()
    records = sorted(records, key=lambda row: (row[0], row[1]))
    rows = [(encoder.intern(family), encoder._ref(family, value),
             int(n), int(f))
            for family, value, n, f in records]
    out = [magic, struct.pack(">B", len(encoder._strings))]
    for token in encoder._strings:
        out.append(struct.pack(">B", len(token)))
        out.append(token)
    out.append(struct.pack(">H", len(rows)))
    for family_id, value_id, n, f in rows:
        out.append(struct.pack(">BBII", family_id, value_id, n, f))
    return b"".join(out)


def decode_block(data):
    """Inverse of :func:`encode_block`; returns ``(magic, records)``."""
    offset = 0

    def take(size):
        nonlocal offset
        chunk = data[offset:offset + size]
        if len(chunk) != size:
            raise ValueError("truncated edr block")
        offset += size
        return chunk

    magic = take(4)
    dict_size = struct.unpack(">B", take(1))[0]
    strings = []
    for _ in range(dict_size):
        length = struct.unpack(">B", take(1))[0]
        strings.append(take(length).decode("utf-8"))
    count = struct.unpack(">H", take(2))[0]
    records = []
    for _ in range(count):
        family_id, value_id, n, f = struct.unpack(">BBII", take(10))
        records.append((strings[family_id], _resolve(strings, value_id), n, f))
    return magic, records
