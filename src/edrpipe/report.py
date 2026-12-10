"""Reporting: fold decisions and counters into one summary mapping.

Contract
--------
``FIELDS``
    Every name :func:`build` is expected to carry: ingest, query, cache, index,
    quality and identity counters.

``build(hits, truth=None, metrics=None) -> dict``
    ``truth`` maps ``eid`` to ``0``/``1``; ``metrics`` is the pipeline counter
    mapping.  ``digest`` covers the decisions in ``eid`` order so two runs over
    the same rows agree no matter which order the rows arrived in.

``render(summary) -> str``
    One line per field, stable given the same mapping.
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

COUNTERS = (
    "rows_seen", "accepted", "rejected",
    "queries_seen", "queries_answered", "queries_rejected",
    "ingest_ops", "index_ops", "query_ops",
    "cache_hits", "cache_misses", "index_probes", "entries",
)


def _ratio(numerator, denominator):
    return float(numerator) / float(denominator) if denominator else 0.0


def build(hits, truth=None, metrics=None):
    """Build the operational summary for ``hits``."""
    truth = truth or {}
    metrics = metrics or {}
    tp = fp = fn = tn = 0
    flagged = 0
    for hit in hits:
        if hit.get("flag"):
            flagged += 1
        wanted = truth.get(hit.get("eid"))
        if wanted is None:
            continue
        if hit.get("flag") and wanted:
            tp += 1
        elif hit.get("flag"):
            fp += 1
        elif wanted:
            fn += 1
        else:
            tn += 1
    recall = _ratio(tp, tp + fn)
    precision = _ratio(tp, tp + fp)
    f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)
    digest = hashlib.sha256(
        "|".join(
            "%s:%d" % (hit["eid"], 1 if hit.get("flag") else 0)
            for hit in sorted(hits, key=lambda item: item["eid"])
        ).encode("utf-8")
    ).hexdigest()
    report = {
        "flagged": flagged,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "recall": round(recall, 6),
        "precision": round(precision, 6),
        "f1": round(f1, 6),
        "digest": digest,
    }
    for name in COUNTERS:
        report[name] = int(metrics.get(name, 0))
    for name in FIELDS:
        report.setdefault(name, 0)
    return report


def render(summary):
    """Render a summary as text."""
    return "\n".join("%s=%s" % (name, summary.get(name)) for name in sorted(summary))
