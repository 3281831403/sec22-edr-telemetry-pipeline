"""Intake: turn raw endpoint telemetry rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``eid`` (str), ``seen`` (int seconds),
    ``host`` (str), ``os`` (str), ``signature`` (str), ``action`` (str),
    ``risk`` (int 0..100), ``compromised`` (int 0/1).  ``PLATFORMS``, ``SIGNATURES`` and
    ``ACTIONS`` are the accepted code sets; ``os`` and ``action`` are kept in lower
    case and ``signature`` in upper case.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA`, every
    value in canonical form.  Raises :class:`Rejected` for anything that is not
    a well formed observation.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once.  A row whose ``eid`` already appeared earlier
    in the same batch is refused as ``duplicate:eid``.

The meter is charged one ``ingest_ops`` unit per canonical field that has to be
read, plus one unit per row for the duplicate check.
"""

from __future__ import annotations

SCHEMA = ('eid', 'seen', 'host', 'os', 'signature', 'action', 'risk', 'compromised')
PLATFORMS = frozenset({"win10", "win11", "macos", "ubuntu", "rhel", "alpine"})
SIGNATURES = frozenset({"CLEAN", "LOW", "HIGH", "PUA"})
ACTIONS = frozenset({"exec", "file", "net", "reg"})
MAX_BAND = 100
MAX_SEEN = 4_102_444_800
_ID_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_-")
_VALUE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-_/:")


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _id(value):
    if not isinstance(value, str):
        raise Rejected("bad:eid")
    token = value.strip()
    if not 1 <= len(token) <= 64:
        raise Rejected("bad:eid")
    if any(ch not in _ID_CHARS for ch in token):
        raise Rejected("bad:eid")
    return token


def _primary(value):
    if not isinstance(value, str):
        raise Rejected("bad:host")
    token = value.strip().lower()
    if not 1 <= len(token) <= 64:
        raise Rejected("bad:host")
    if any(ch not in _VALUE_CHARS for ch in token):
        raise Rejected("bad:host")
    return token


def _code(value, field, allowed, upper):
    if not isinstance(value, str):
        raise Rejected("bad:" + field)
    code = value.strip()
    code = code.upper() if upper else code.lower()
    if code not in allowed:
        raise Rejected("bad:" + field)
    return code


def _int(value, field, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        raise Rejected("bad:" + field)
    if not low <= value <= high:
        raise Rejected("bad:" + field)
    return int(value)


def _label(value):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        if value not in (0, 1):
            raise Rejected("bad:compromised")
        return int(value)
    if isinstance(value, str) and value.strip() in ("0", "1"):
        return int(value.strip())
    raise Rejected("bad:compromised")


def normalize_record(raw, meter=None):
    """Validate one raw row and return its canonical form."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops", len(SCHEMA))
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        value = raw[name]
        if name == "eid":
            out[name] = _id(value)
        elif name == "seen":
            out[name] = _int(value, name, 1, MAX_SEEN)
        elif name == "host":
            out[name] = _primary(value)
        elif name == "os":
            out[name] = _code(value, name, PLATFORMS, False)
        elif name == "signature":
            out[name] = _code(value, name, SIGNATURES, True)
        elif name == "action":
            out[name] = _code(value, name, ACTIONS, False)
        elif name == "risk":
            out[name] = _int(value, name, 0, MAX_BAND)
        else:
            out[name] = _label(value)
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, dropping duplicates and malformed rows."""
    accepted = []
    rejected = []
    seen = set()
    for position, raw in enumerate(rows):
        try:
            record = normalize_record(raw, meter)
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
            continue
        bump(meter, "ingest_ops")
        if record["eid"] in seen:
            rejected.append({"index": position, "reason": "duplicate:eid"})
            continue
        seen.add(record["eid"])
        accepted.append(record)
    return {"accepted": accepted, "rejected": rejected}
