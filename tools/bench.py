"""Print every goal of the endpoint telemetry pipeline next to its budget.

The numbers come from the pipeline counters and from the snapshot itself, so
they are readable even while the summary is still missing fields.

Usage:
    python tools/bench.py
    python tools/bench.py --scale small
    python tools/bench.py --scale large
    python tools/bench.py --scale tenfold
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from corpus import make_corpus, malformed_rows, quality, truth_of  # noqa: E402

import edrpipe  # noqa: E402

CACHE_CAPACITY = 64
INDEX_KEYS = 54

PROFILES = {
    "small": {
        "seed": 5101, "rows": 550, "queries": 275,
        "f1": 0.835, "query_ops": 1614, "ingest_ops": 5198,
        "bytes": 1330, "index_ops": 2888,
    },
    "large": {
        "seed": 7101, "rows": 1100, "queries": 550,
        "f1": 0.784, "query_ops": 3058, "ingest_ops": 10395,
        "bytes": 1351, "index_ops": 5775,
    },
    "tenfold": {
        "seed": 7101, "rows": 11000, "queries": 5500,
        "f1": 0.829, "query_ops": 29046,
        "ingest_ops": 103950, "bytes": 1479,
        "index_ops": 57750,
    },
}


def consistency_gaps(pipe):
    gaps = 0
    for family, value, n, f in pipe.cache.entries():
        stat = pipe.index.examine(family, value)
        if (n, f) != (stat["n"], stat["f"]):
            gaps += 1
    return gaps


def run(scale):
    profile = PROFILES[scale]
    rows = profile["rows"]
    queries = profile["queries"]
    feed, asked = make_corpus(profile["seed"], rows, queries)
    truth = truth_of(asked)
    out = edrpipe.run(feed, asked, truth)
    recall, precision, f1 = quality(out["decisions"], truth)

    pipe = edrpipe.Pipeline()
    pipe.ingest(feed)
    pipe.query(asked)
    counters = pipe.metrics()
    query_ops = int(counters.get("query_ops", 0))
    ingest_ops = int(counters.get("ingest_ops", 0))
    index_ops = int(counters.get("index_ops", 0))
    size = len(pipe.snapshot())
    cached = len(pipe.cache.entries())
    gaps = consistency_gaps(pipe)
    entries = pipe.index.entries()
    missing = [name for name in edrpipe.report.FIELDS if name not in out["report"]]

    bad = malformed_rows(60)
    entries_before = pipe.index.entries()
    refused = pipe.ingest(bad)["rejected"]
    growth = pipe.index.entries() - entries_before

    shuffled = edrpipe.run(list(reversed(feed)), asked, truth)
    stable = out["snapshot"] == shuffled["snapshot"]
    decisions_stable = ({hit["eid"]: hit["flag"] for hit in out["decisions"]}
                        == {hit["eid"]: hit["flag"] for hit in shuffled["decisions"]})

    print("scale=%s rows=%d queries=%d" % (scale, rows, queries))
    print("  quality f1        current %.4f   floor %.4f   ok=%s"
          % (f1, profile["f1"], f1 >= profile["f1"]))
    print("  query_ops         current %-9d ceil %-9d ok=%s"
          % (query_ops, profile["query_ops"], query_ops <= profile["query_ops"]))
    print("  ingest_ops        current %-9d ceil %-9d ok=%s"
          % (ingest_ops, profile["ingest_ops"], ingest_ops <= profile["ingest_ops"]))
    print("  index_ops         current %-9d ceil %-9d ok=%s"
          % (index_ops, profile["index_ops"], index_ops <= profile["index_ops"]))
    print("  snapshot_bytes    current %-9d ceil %-9d ok=%s"
          % (size, profile["bytes"], size <= profile["bytes"]))
    print("  index_entries     current %-9d expect %-9d ok=%s"
          % (entries, INDEX_KEYS, entries == INDEX_KEYS))
    print("  cache_gaps        current %-9d ceil %-9d ok=%s" % (gaps, 0, gaps == 0 and cached > 0))
    print("  cached_entries    current %-9d ceil %-9d ok=%s"
          % (cached, CACHE_CAPACITY, 0 < cached <= CACHE_CAPACITY))
    print("  refused_rows      current %-9d need %-9d ok=%s"
          % (refused, len(bad), refused == len(bad)))
    print("  entries_growth    current %-9d need %-9d ok=%s" % (growth, 0, growth == 0))
    print("  order_stable      current %-9s need yes      ok=%s" % (stable, stable))
    print("  decisions_stable  current %-9s need yes      ok=%s"
          % (decisions_stable, decisions_stable))
    print("  report_fields     current %-9d expect %-9d ok=%s"
          % (len(edrpipe.report.FIELDS) - len(missing), len(edrpipe.report.FIELDS), not missing))
    print("  recall            current %.4f" % recall)
    print("  precision         current %.4f" % precision)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scale", choices=sorted(PROFILES), default=None)
    args = parser.parse_args()
    for scale in ([args.scale] if args.scale else sorted(PROFILES)):
        run(scale)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
