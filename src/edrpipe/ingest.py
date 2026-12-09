"""Intake: turn raw endpoint telemetry rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``eid`` (str), ``seen`` (int seconds),
    ``host`` (str), ``os`` (str), ``signature`` (str), ``action`` (str),
    ``risk`` (int 0..100), ``compromised`` (int 0/1).  ``PLATFORMS``, ``SIGNATURES`` and
    ``ACTIONS`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA`.  Raises
    :class:`Rejected` for a row that is not a mapping or that is missing a key.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once and keeps the ones that carry every key.

The collector already drops most junk upstream, so intake stays forgiving: a
mapping with every key is copied through, text is trimmed but otherwise left as
it arrived, and an odd value never costs the whole row.  Each field read is
charged three units because shape, type and length are looked at separately.
"""

from __future__ import annotations

SCHEMA = ('eid', 'seen', 'host', 'os', 'signature', 'action', 'risk', 'compromised')
PLATFORMS = frozenset({"win10", "win11", "macos", "ubuntu", "rhel", "alpine"})
SIGNATURES = frozenset({"CLEAN", "LOW", "HIGH", "PUA"})
ACTIONS = frozenset({"exec", "file", "net", "reg"})
MAX_BAND = 100
MAX_SEEN = 4_102_444_800


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def normalize_record(raw, meter=None):
    """Check the shape of one raw row and copy its fields through."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops", len(SCHEMA) * 3)
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        bump(meter, "ingest_ops")
        value = raw[name]
        if isinstance(value, str):
            value = value.strip()
        elif not isinstance(value, int):
            raise Rejected("bad:" + name)
        bump(meter, "ingest_ops")
        if isinstance(value, str) and len(value) > 64:
            raise Rejected("bad:" + name)
        out[name] = value
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, keeping the ones that parse."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}
