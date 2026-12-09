"""Intake: turn raw endpoint telemetry rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``eid`` (str), ``seen`` (int seconds),
    ``host`` (str), ``os`` (str), ``signature`` (str), ``action`` (str),
    ``risk`` (int 0..100), ``compromised`` (int 0/1).  ``PLATFORMS``,
    ``SIGNATURES`` and ``ACTIONS`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA`, with text
    trimmed and folded to its canonical casing.  Raises :class:`Rejected` for a
    row that is not a mapping, that misses a key, that carries a value of the
    wrong shape or outside the accepted domain.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once and keeps the ones that pass every check.  A
    rejected row never reaches the index and is reported with one reason each.

Each accepted observation is charged three ``ingest_ops`` units (one per shape
pass: presence, type, domain); a refusal is charged a single unit because the
failing check ends the work on that row.
"""

from __future__ import annotations

SCHEMA = ('eid', 'seen', 'host', 'os', 'signature', 'action', 'risk', 'compromised')
PLATFORMS = frozenset({"win10", "win11", "macos", "ubuntu", "rhel", "alpine"})
SIGNATURES = frozenset({"CLEAN", "LOW", "HIGH", "PUA"})
ACTIONS = frozenset({"exec", "file", "net", "reg"})
MAX_BAND = 100
MAX_SEEN = 4_102_444_800
MAX_TEXT = 64
ACCEPT_COST = 3
REJECT_COST = 1


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _text(value, name):
    """Trim and keep a string field, refusing anything else or too long."""
    if not isinstance(value, str):
        raise Rejected("bad:" + name)
    value = value.strip()
    if not value or len(value) > MAX_TEXT:
        raise Rejected("bad:" + name)
    return value


def _integer(value, name):
    """Keep a genuine integer (booleans are not accepted as integers)."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise Rejected("bad:" + name)
    return value


def _refuse(meter, reason):
    """Charge one rejection unit and raise the matching :class:`Rejected`."""
    bump(meter, "ingest_ops", REJECT_COST)
    raise Rejected(reason)


def normalize_record(raw, meter=None):
    """Check the shape of one raw row and canonicalise its fields."""
    if not isinstance(raw, dict):
        _refuse(meter, "not-a-mapping")
    for name in SCHEMA:
        if name not in raw:
            _refuse(meter, "missing:" + name)

    try:
        eid = _text(raw["eid"], "eid")
        seen = _integer(raw["seen"], "seen")
        host = _text(raw["host"], "host").lower()
        os_name = _text(raw["os"], "os").lower()
        signature = _text(raw["signature"], "signature").upper()
        action = _text(raw["action"], "action").lower()
        risk = _integer(raw["risk"], "risk")
        compromised = _integer(raw["compromised"], "compromised")
    except Rejected as exc:
        _refuse(meter, str(exc))

    if not 0 < seen <= MAX_SEEN:
        _refuse(meter, "bad:seen")
    if os_name not in PLATFORMS:
        _refuse(meter, "bad:os")
    if signature not in SIGNATURES:
        _refuse(meter, "bad:signature")
    if action not in ACTIONS:
        _refuse(meter, "bad:action")
    if not 0 <= risk <= MAX_BAND:
        _refuse(meter, "bad:risk")
    if compromised not in (0, 1):
        _refuse(meter, "bad:compromised")

    bump(meter, "ingest_ops", ACCEPT_COST)
    return {
        "eid": eid,
        "seen": seen,
        "host": host,
        "os": os_name,
        "signature": signature,
        "action": action,
        "risk": risk,
        "compromised": compromised,
    }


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
