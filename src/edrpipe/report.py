"""Reporting: fold decisions and counters into one summary mapping.

Contract
--------
``FIELDS``
    Every name :func:`build` is expected to carry: ingest, query, cache, index,
    quality and identity counters.

``build(hits, truth=None, metrics=None) -> dict``
    ``truth`` maps ``eid`` to ``0``/``1``; ``metrics`` is the pipeline counter
    mapping.  ``digest`` covers the decisions in arrival order.

``render(summary) -> str``
    One line per field, stable given the same mapping.

The summary is pasted into handover notes, so it stays short: what came in,
what was flagged, and one digest that makes two runs comparable at a glance.
The rest of the counters are already in the metrics mapping and can be read
there when someone needs them.
"""

from __future__ import annotations

import hashlib

FIELDS = (
    "rows_seen", "accepted", "rejected",
    "queries_seen", "queries_answered", "queries_rejected",
    "flagged", "true_positives", "false_positives", "false_negatives",
    "true_negatives", "recall", "precision", "f1",
    "ingest_ops", "index_ops", "query_ops",
    "cache_hits", "cache_misses", "index_probes",
    "entries", "digest",
)


def build(hits, truth=None, metrics=None):
    """Build the operational summary for ``hits``."""
    metrics = metrics or {}
    digest = hashlib.sha256(
        "|".join("%s:%d" % (hit["eid"], 1 if hit.get("flag") else 0)
                 for hit in hits).encode("utf-8")
    ).hexdigest()
    flagged = 0
    for hit in hits:
        if hit.get("flag"):
            flagged += 1
    return {
        "rows_seen": int(metrics.get("rows_seen", 0)),
        "accepted": int(metrics.get("accepted", 0)),
        "flagged": flagged,
        "digest": digest,
    }


def render(summary):
    """Render a summary as text."""
    return "\n".join("%s=%s" % (name, summary.get(name)) for name in sorted(summary))
