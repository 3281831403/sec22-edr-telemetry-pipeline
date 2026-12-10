"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Normalises a batch and folds the accepted observations into the index.

``Pipeline.query(rows) -> [hit, ...]``
    Normalises the query rows, drops the malformed ones and returns one
    decision per accepted query.

``Pipeline.snapshot() -> bytes``
    One deterministic byte string for the whole model state.

``Pipeline.metrics() -> dict``
    Counter mapping, including the current number of index entries.

``Pipeline.report(truth=None) -> dict``
    :func:`edrpipe.report.build` over the last decisions, plus ``bytes``.

``run(rows, queries, truth=None) -> {"decisions", "report", "snapshot",
"bytes"}``
    One-shot helper used by the checks and by ``tools/bench.py``.
"""

from __future__ import annotations

from . import cache as cache_module
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module

HEADER = b"EDP1"


class Pipeline:
    """Model state for one endpoint telemetry corpus."""

    def __init__(self):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index)
        self._meter = {}
        self._hits = []

    # -- state ---------------------------------------------------------
    @property
    def index(self):
        return self._index

    @property
    def cache(self):
        return self._cache

    def ingest(self, rows):
        rows = list(rows)
        batch = ingest.ingest_batch(rows, self._meter)
        for record in batch["accepted"]:
            self._index.add(record, self._meter)
        ingest.bump(self._meter, "rows_seen", len(rows))
        ingest.bump(self._meter, "accepted", len(batch["accepted"]))
        ingest.bump(self._meter, "rejected", len(batch["rejected"]))
        return {"accepted": len(batch["accepted"]), "rejected": len(batch["rejected"])}

    def query(self, rows):
        rows = list(rows)
        records = []
        rejected = 0
        for raw in rows:
            try:
                records.append(ingest.normalize_record(raw))
            except ingest.Rejected:
                rejected += 1
        self._hits = query_module.decide(self._index, self._cache, records, self._meter)
        ingest.bump(self._meter, "queries_seen", len(rows))
        ingest.bump(self._meter, "queries_answered", len(records))
        ingest.bump(self._meter, "queries_rejected", rejected)
        return self._hits

    def metrics(self):
        counters = dict(self._meter)
        counters["entries"] = self._index.entries()
        return counters

    def snapshot(self):
        body = self._index.dump() + self._cache.dump()
        return HEADER + len(body).to_bytes(4, "big") + body

    def report(self, truth=None):
        summary = report_module.build(self._hits, truth, self.metrics())
        summary["bytes"] = len(self.snapshot())
        return summary


def run(rows, queries, truth=None):
    """Ingest a endpoint telemetry batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    snapshot = pipe.snapshot()
    summary = report_module.build(hits, truth, pipe.metrics())
    summary["bytes"] = len(snapshot)
    return {"decisions": hits, "report": summary, "snapshot": snapshot, "bytes": len(snapshot)}
