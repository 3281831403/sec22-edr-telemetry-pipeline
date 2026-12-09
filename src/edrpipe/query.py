"""Decision scoring: decide which observations are worth a hit.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the five keys it used.

``decide(index, cache, records, meter=None) -> [{"eid", "flag", "score",
"keys"}, ...]``
    One entry per valid input record; a record is flagged once its log-odds
    score reaches :data:`HIT_THRESHOLD`.  Rows that cannot be normalised are
    skipped, bumping ``queries_rejected`` without disturbing the rest.

The scorer is a Naive Bayes model over the five attribute families.  Each
family's positive rate comes from the index through the read-through cache
(four cached lookups); the ``band`` rate is read directly from the index.  With
smoothed Bernoulli odds relative to the learned prior, one record costs four
``query_ops`` units regardless of corpus size, so the answer path stays flat as
the cohort grows.
"""

from __future__ import annotations

import math

from .ingest import Rejected, bump, normalize_record
from .index import FAMILIES, key_of

CACHED_FAMILIES = ("host", "os", "signature", "action")
HIT_THRESHOLD = -0.15
ALPHA = 2.0
_EPS = 1e-9


def _log_odds(p):
    p = min(max(p, _EPS), 1.0 - _EPS)
    return math.log(p / (1.0 - p))


def score_record(index, cache, record, meter=None):
    """Naive Bayes log-odds for one record using the five family counters."""
    keys = [[family, key_of(family, record)] for family in FAMILIES]
    prior = index.prior()
    score = _log_odds(prior)
    base = _log_odds(prior)
    for family in CACHED_FAMILIES:
        value = key_of(family, record)
        stat = cache.lookup(family, value, meter)
        if stat is None or stat["n"] == 0:
            continue
        rate = (stat["f"] + ALPHA) / (stat["n"] + 2 * ALPHA)
        score += _log_odds(rate) - base
    band_stat = index.examine("band", key_of("band", record))
    if band_stat["n"]:
        rate = (band_stat["f"] + ALPHA) / (band_stat["n"] + 2 * ALPHA)
        score += _log_odds(rate) - base
    return float(score), keys


def decide(index, cache, records, meter=None):
    """Flag every record whose posterior log-odds clear the threshold."""
    hits = []
    for raw in records:
        try:
            record = normalize_record(raw)
        except Rejected:
            bump(meter, "queries_rejected")
            continue
        score, keys = score_record(index, cache, record, meter)
        hits.append({"eid": record.get("eid"), "flag": score >= HIT_THRESHOLD,
                     "score": score, "keys": keys})
    return hits
