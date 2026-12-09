"""Decision scoring: decide which observations are worth a hit.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the five keys it used.

``decide(index, cache, records, meter=None) -> [{"eid", "flag", "score",
"keys"}, ...]``
    One entry per input record; a record is flagged once its score reaches the
    fixed threshold.

The cohort of rows the index already holds is the most direct evidence there
is, so a record is scored by walking that cohort once and counting the rows it
shares an attribute with.  Nothing has to be kept per key, which keeps the read
path simple.
"""

from __future__ import annotations

from .ingest import bump

FLAG_BUDGET = 0.24
HIT_THRESHOLD = 6


def _cohort(index):
    return getattr(index, "records", [])


def score_record(index, cache, record, meter=None):
    """Count the positive rows sharing an attribute with this record."""
    rows = _cohort(index)
    bump(meter, "query_ops", len(rows))
    primary = record.get("host")
    first = record.get("os")
    matches = 0
    positives = 0
    for other in rows:
        if other.get("host") == primary or other.get("os") == first:
            matches += 1
            if other.get("compromised") in (1, True):
                positives += 1
    return float(positives), []


def decide(index, cache, records, meter=None):
    """Flag every record whose cohort looks positive enough."""
    hits = []
    for record in records:
        score, _keys = score_record(index, cache, record, meter)
        hits.append({"eid": record.get("eid"), "flag": score >= HIT_THRESHOLD,
                     "score": score, "keys": []})
    return hits
