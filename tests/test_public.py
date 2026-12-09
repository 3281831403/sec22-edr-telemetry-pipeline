"""Public acceptance checks for sec22-edr-telemetry-pipeline.

Every check builds a deterministic endpoint telemetry stream from a seed, runs the pipeline
over it and compares the delivered answers with the labels and with the
published budgets.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from corpus import make_corpus, malformed_rows, quality, truth_of  # noqa: E402

import edrpipe  # noqa: E402

F1_MIN = 0.835
BYTES_MAX = 1330
CACHE_CAPACITY = 64


def test_end_to_end_shape():
    feed, asked = make_corpus(5301, 240, 120)
    out = edrpipe.run(feed, asked, truth_of(asked))
    assert len(out["decisions"]) == len(asked), "one decision per query row"
    for hit in out["decisions"]:
        assert {"eid", "flag", "score", "keys"} <= set(hit), "each decision carries its keys"
        assert isinstance(hit["keys"], list) and len(hit["keys"]) == 5
    summary = out["report"]
    for field in edrpipe.report.FIELDS:
        assert field in summary, "summary is missing %s" % field
    assert summary["queries_answered"] == len(asked)
    assert 0 < summary["flagged"] < len(asked), "the flag column must not be empty or full"
    assert summary["bytes"] == len(out["snapshot"])


def test_quality_and_size_at_small_scale():
    feed, asked = make_corpus(5101, 550, 275)
    out = edrpipe.run(feed, asked, truth_of(asked))
    recall, precision, f1 = quality(out["decisions"], truth_of(asked))
    assert f1 >= F1_MIN, "f1 %.4f below %.2f (recall %.3f, precision %.3f)" % (
        f1, F1_MIN, recall, precision)
    assert out["report"]["bytes"] <= BYTES_MAX, "model snapshot %d bytes above %d" % (
        out["report"]["bytes"], BYTES_MAX)


def test_cached_counters_agree_with_the_index():
    pipe = edrpipe.Pipeline()
    feed, asked = make_corpus(5201, 550, 200, focus=5)
    pipe.ingest(feed)
    pipe.query(asked)
    assert pipe.cache.entries(), "the query pass cached nothing"
    assert len(pipe.cache.entries()) <= CACHE_CAPACITY
    more, _ = make_corpus(5202, 200, 0)
    pipe.ingest(more)
    pipe.query(asked)
    cached = pipe.cache.entries()
    assert cached, "the query pass cached nothing"
    assert len(cached) <= CACHE_CAPACITY
    for family, value, n, f in cached:
        stat = pipe.index.examine(family, value)
        assert (n, f) == (stat["n"], stat["f"]), (
            "cached counters for %s=%s disagree with the index" % (family, value))


def test_malformed_rows_leave_no_state():
    pipe = edrpipe.Pipeline()
    bad = malformed_rows(120)
    result = pipe.ingest(bad)
    assert result["rejected"] == len(bad), "every malformed row must be refused"
    assert result["accepted"] == 0
    assert pipe.index.entries() == 0, "refused rows must not enter the model"
    feed, _ = make_corpus(5203, 60, 0)
    result = pipe.ingest(feed)
    assert result["accepted"] == len(feed)
    assert pipe.index.entries() > 0
    assert pipe.metrics().get("rejected", 0) == len(bad)


def test_row_order_does_not_change_the_model():
    feed, asked = make_corpus(5205, 300, 100)
    truth = truth_of(asked)
    first = edrpipe.run(feed, asked, truth)
    second = edrpipe.run(list(reversed(feed)), asked, truth)
    assert first["snapshot"] == second["snapshot"], "the stored model depends on row order"
    assert ({hit["eid"]: hit["flag"] for hit in first["decisions"]}
            == {hit["eid"]: hit["flag"] for hit in second["decisions"]})
