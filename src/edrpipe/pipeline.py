"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Validates the batch once; accepted canonical rows are folded into the
    index, rejected rows never reach it.

``Pipeline.query(rows) -> [hit, ...]``
    Answers one decision per valid query row; malformed rows are skipped and
    counted under ``queries_rejected``.

``Pipeline.snapshot() -> bytes``
    One compact, order-independent byte string for the whole model state: the
    index counter cells followed by the cache residents.

``Pipeline.load(data) -> Pipeline`` (classmethod)
    Rebuild an equivalent model from a snapshot.

``Pipeline.metrics() -> dict``
    Counter mapping.

``Pipeline.report(truth=None) -> dict``
    :func:`edrpipe.report.build` over the last decisions.

``run(rows, queries, truth=None) -> {"decisions", "report", "snapshot",
"bytes"}``
    One-shot helper used by the checks and by ``tools/bench.py``.

The snapshot holds counters only, never raw rows, and every listing is sorted,
so two folds of the same batch in different orders serialise to identical
bytes.
"""

from __future__ import annotations

from . import cache as cache_module
from . import codec
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module

HEADER = codec.MAGIC


class Pipeline:
    """Model state for one endpoint telemetry corpus."""

    def __init__(self):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index)
        self._meter = {}
        self._hits = []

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
        return {"accepted": len(batch["accepted"]),
                "rejected": len(batch["rejected"])}

    def query(self, rows):
        rows = list(rows)
        self._hits = query_module.decide(self._index, self._cache, rows, self._meter)
        ingest.bump(self._meter, "queries_seen", len(rows))
        ingest.bump(self._meter, "queries_answered", len(self._hits))
        self._meter["entries"] = self._index.entries()
        return self._hits

    def metrics(self):
        return dict(self._meter)

    def snapshot(self):
        total, positives = self._index.totals()
        encoder = codec.Encoder()
        return encoder.build(total, positives,
                             self._index.cell_records(),
                             self._cache.key_records())

    @classmethod
    def load(cls, data):
        decoded = codec.decode(data)
        pipe = cls()
        pipe._index.load_records(decoded["index"], decoded["total"],
                                 decoded["positives"])
        cache_records = [(position, family, value)
                         for family, value, position in decoded["cache"]]
        pipe._cache.load_key_records(cache_records)
        return pipe

    def report(self, truth=None):
        return report_module.build(self._hits, truth, self._meter)


def run(rows, queries, truth=None):
    """Ingest an endpoint telemetry batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    snapshot = pipe.snapshot()
    summary = report_module.build(hits, truth, pipe.metrics())
    summary["bytes"] = len(snapshot)
    return {"decisions": hits, "report": summary, "snapshot": snapshot,
            "bytes": len(snapshot)}
