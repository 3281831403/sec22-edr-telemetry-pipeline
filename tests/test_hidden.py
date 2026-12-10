"""Hidden acceptance suite for sec22-edr-telemetry-pipeline.

Thirty checks: decision quality at low and high label noise, query cost at the
base scale and at ten times the base scale, snapshot size and ingest cost,
cache and index agreement including the capacity 0/1 boundary, serialization
round trip, refusal handling with zero state growth, repeatability under row
and query permutations, the malformed-input matrix and summary completeness.
Every check is self-contained and rebuilds its own deterministic corpus from a
seed.
"""

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sec22-edr-telemetry-pipeline" / "src"))

import edrpipe  # noqa: E402
import edrpipe.index as index_module  # noqa: E402

# ---------------------------------------------------------------- budgets
F1_MIN = 0.784
F1_NOISE_MIN = 0.704
F1_LOW_NOISE_MIN = 0.789
F1_HIGH_NOISE_MIN = 0.704
QUERY_OPS_MAX = 3058
QUERY_OPS_FOCUS_MAX = 1123
INGEST_OPS_MAX = 10395
INGEST_OPS_SMALL_MAX = 2027
INDEX_OPS_MAX = 5775
BYTES_MAX = 1351
BYTES_SECOND_MAX = 1357
TENFOLD_QUERY_OPS_MAX = 29046
TENFOLD_INGEST_OPS_MAX = 103950
TENFOLD_INDEX_OPS_MAX = 57750
TENFOLD_BYTES_MAX = 1479
TENFOLD_F1_MIN = 0.829
CACHE_CAPACITY = 64
FAMILY_COUNT = 5
INDEX_KEYS_EXPECT = 54

LARGE_ROWS = 1100
LARGE_QUERIES = 550
FOCUS = 5
TENFOLD_ROWS = 11000
TENFOLD_QUERIES = 5500

# ---------------------------------------------------------------- corpus
"""Deterministic endpoint telemetry corpus used by the public checks.

The corpus is generated from a seed only, so every check that names the same
seed and sizes sees exactly the same rows.
"""

import random

PLATFORMS = ("win10", "win11", "macos", "ubuntu", "rhel", "alpine")
SIGNATURES = ("CLEAN", "LOW", "HIGH", "PUA")
ACTIONS = ("exec", "file", "net", "reg")
WATCHED_PLATFORMS = {"win10", "win11"}
RISKY_SIGNATURES = {"HIGH", "PUA"}
RISKY_ACTIONS = {"net", "reg"}
CONF_BANDS = (40, 70, 90)
NUM_VALUES = (12, 33, 55, 78, 93, 99)
BAD_C2 = "BOGUS"
BAD_C3 = "bogus"


def band_of(value):
    """Bucket the risk reading into one of ``g0``..``g3``."""
    for position, edge in enumerate(CONF_BANDS):
        if value < edge:
            return "g" + str(position)
    return "g3"


def _row(rnd, position, values, hot, dirty, noise):
    primary = values[rnd.randrange(len(values))]
    first = rnd.choice(PLATFORMS)
    second = rnd.choice(SIGNATURES)
    third = rnd.choice(ACTIONS)
    band = rnd.choice(NUM_VALUES)
    points = (
        int(first in WATCHED_PLATFORMS)
        + int(second in RISKY_SIGNATURES)
        + int(third in RISKY_ACTIONS)
        + int(band_of(band) == "g3")
        + int(hot[primary])
    )
    label = 1 if points >= 3 else 0
    if rnd.random() < noise:
        label ^= 1
    primary_raw = primary.upper() if rnd.random() < dirty else primary
    first_raw = " " + first.upper() + " " if rnd.random() < dirty else first
    second_raw = second.lower() if rnd.random() < dirty else second
    third_raw = third.upper() if rnd.random() < dirty else third
    return {
        "eid": "e%05d" % position,
        "seen": 1_700_000_000 + position,
        "host": primary_raw,
        "os": first_raw,
        "signature": second_raw,
        "action": third_raw,
        "risk": band,
        "compromised": label,
    }


def make_corpus(seed, rows, queries, dirty=0.3, noise=0.03, focus=None):
    """Return ``(feed_rows, query_rows)`` for one seed.

    ``focus`` limits the query rows to the first ``focus`` values, which makes a
    warm, repetitive query stream.
    """
    rnd = random.Random(seed)
    values = ["h%03d.host" % position for position in range(36)]
    hot = {value: position % 4 == 0 for position, value in enumerate(values)}
    feed = [_row(rnd, position, values, hot, dirty, noise) for position in range(rows)]
    query_values = values[:focus] if focus else values
    asked = [_row(rnd, position + rows, query_values, hot, dirty, noise)
             for position in range(queries)]
    return feed, asked


def truth_of(rows):
    return {row["eid"]: row["compromised"] for row in rows}


def quality(decisions, truth):
    """Return ``(recall, precision, f1)`` of the flag column."""
    tp = fp = fn = 0
    for hit in decisions:
        wanted = truth.get(hit["eid"], 0)
        if hit["flag"] and wanted:
            tp += 1
        elif hit["flag"]:
            fp += 1
        elif wanted:
            fn += 1
    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)
    return recall, precision, f1


def malformed_rows(count, seed=9001):
    """Rows that a strict reader must refuse."""
    out = []
    for position in range(count):
        kind = position % 6
        row = {
            "eid": "m%05d" % position,
            "seen": 1_700_000_000 + position,
            "host": "h%03d.host" % (position % 20),
            "os": "win10",
            "signature": "CLEAN",
            "action": "exec",
            "risk": 88,
            "compromised": 1,
        }
        if kind == 0:
            del row["host"]
        elif kind == 1:
            row["signature"] = BAD_C2
        elif kind == 2:
            row["risk"] = -5
        elif kind == 3:
            row["compromised"] = "yes"
        elif kind == 4:
            row["action"] = BAD_C3
        else:
            row["seen"] = 0
        out.append(row)
    return out


def flagged_map(decisions):
    return {hit["eid"]: bool(hit["flag"]) for hit in decisions}


# ---------------------------------------------------------------- quality
def test_hit_quality_large_seed_a():
    feed, asked = make_corpus(7101, LARGE_ROWS, LARGE_QUERIES)
    out = edrpipe.run(feed, asked, truth_of(asked))
    recall, precision, f1 = quality(out["decisions"], truth_of(asked))
    assert f1 >= F1_MIN, "f1 %.4f below %.2f (recall %.3f, precision %.3f)" % (
        f1, F1_MIN, recall, precision)


def test_hit_quality_large_seed_b():
    feed, asked = make_corpus(7113, LARGE_ROWS, LARGE_QUERIES)
    out = edrpipe.run(feed, asked, truth_of(asked))
    recall, precision, f1 = quality(out["decisions"], truth_of(asked))
    assert f1 >= F1_MIN, "f1 %.4f below %.2f (recall %.3f, precision %.3f)" % (
        f1, F1_MIN, recall, precision)


def test_hit_quality_under_label_noise():
    feed, asked = make_corpus(7101, LARGE_ROWS, LARGE_QUERIES, noise=0.08)
    out = edrpipe.run(feed, asked, truth_of(asked))
    recall, precision, f1 = quality(out["decisions"], truth_of(asked))
    assert f1 >= F1_NOISE_MIN, "f1 %.4f below %.2f under noisy labels" % (f1, F1_NOISE_MIN)


# ---------------------------------------------------------------- latency
def test_query_ops_large():
    feed, asked = make_corpus(7101, LARGE_ROWS, LARGE_QUERIES)
    calls = {"n": 0}
    original = index_module.Index.examine

    def counted(self, family, value, meter=None):
        calls["n"] += 1
        return original(self, family, value, meter)

    index_module.Index.examine = counted
    try:
        out = edrpipe.run(feed, asked, truth_of(asked))
    finally:
        index_module.Index.examine = original
    report = out["report"]
    assert report["query_ops"] <= QUERY_OPS_MAX, "query work %s above %d" % (
        report["query_ops"], QUERY_OPS_MAX)
    assert calls["n"] <= FAMILY_COUNT * len(asked) + 300, "too many index reads: %d" % calls["n"]


def test_query_ops_repeat_indicators():
    feed, asked = make_corpus(7201, 600, 200, focus=FOCUS)
    out = edrpipe.run(feed, asked, truth_of(asked))
    report = out["report"]
    assert report["query_ops"] <= QUERY_OPS_FOCUS_MAX, "warm query work %s above %d" % (
        report["query_ops"], QUERY_OPS_FOCUS_MAX)
    assert report["cache_hits"] > 0, "a repetitive query stream must reuse cached counters"


# ---------------------------------------------------------------- snapshot
def test_snapshot_bytes():
    feed, asked = make_corpus(7101, LARGE_ROWS, LARGE_QUERIES)
    out = edrpipe.run(feed, asked, truth_of(asked))
    assert out["report"]["bytes"] <= BYTES_MAX, "model snapshot %d bytes above %d" % (
        out["report"]["bytes"], BYTES_MAX)
    assert out["report"]["index_ops"] <= INDEX_OPS_MAX, "build work %s above %d" % (
        out["report"]["index_ops"], INDEX_OPS_MAX)


def test_snapshot_bytes_after_second_batch():
    pipe = edrpipe.Pipeline()
    first, asked = make_corpus(7203, 600, 200)
    pipe.ingest(first)
    pipe.query(asked)
    second, _ = make_corpus(7204, 600, 0)
    pipe.ingest(second)
    pipe.query(asked)
    size = len(pipe.snapshot())
    assert size <= BYTES_SECOND_MAX, "model snapshot %d bytes above %d after a second batch" % (
        size, BYTES_SECOND_MAX)


# ---------------------------------------------------------------- ingest
def test_ingest_ops_large():
    feed, _ = make_corpus(7101, LARGE_ROWS, 0)
    pipe = edrpipe.Pipeline()
    result = pipe.ingest(feed)
    assert result["accepted"] == len(feed)
    ops = pipe.metrics().get("ingest_ops", 10 ** 9)
    assert ops <= INGEST_OPS_MAX, "ingest work %s above %d" % (ops, INGEST_OPS_MAX)


def test_ingest_ops_with_rejects():
    feed, _ = make_corpus(7101, 180, 0)
    bad = malformed_rows(60)
    rows = feed[:90] + bad[:30] + feed[90:] + bad[30:]
    pipe = edrpipe.Pipeline()
    result = pipe.ingest(rows)
    assert result["accepted"] == 180, "accepted %s of 180" % result["accepted"]
    assert result["rejected"] == 60, "rejected %s of 60" % result["rejected"]
    ops = pipe.metrics().get("ingest_ops", 10 ** 9)
    assert ops <= INGEST_OPS_SMALL_MAX, "ingest work %s above %d" % (ops, INGEST_OPS_SMALL_MAX)


# ---------------------------------------------------------------- agreement
def test_cache_agrees_with_index():
    pipe = edrpipe.Pipeline()
    feed, asked = make_corpus(7101, LARGE_ROWS, LARGE_QUERIES)
    pipe.ingest(feed)
    pipe.query(asked)
    cached = pipe.cache.entries()
    assert cached, "the query pass cached nothing"
    assert len(cached) <= CACHE_CAPACITY, "cache holds %d entries above %d" % (
        len(cached), CACHE_CAPACITY)
    for family, value, n, f in cached:
        stat = pipe.index.examine(family, value)
        assert (n, f) == (stat["n"], stat["f"]), (
            "cached counters for %s=%s disagree with the index" % (family, value))


def test_cache_refreshes_after_second_batch():
    pipe = edrpipe.Pipeline()
    feed, asked = make_corpus(7205, 600, 200)
    pipe.ingest(feed)
    pipe.query(asked)
    first = set((family, value) for family, value, _n, _f in pipe.cache.entries())
    assert first, "the first query pass cached nothing"
    more, _ = make_corpus(7206, 400, 0)
    pipe.ingest(more)
    pipe.query(asked)
    cached = pipe.cache.entries()
    assert cached, "the second query pass cached nothing"
    for family, value, n, f in cached:
        stat = pipe.index.examine(family, value)
        assert (n, f) == (stat["n"], stat["f"]), (
            "cached counters for %s=%s went stale" % (family, value))


def test_warm_and_cold_decisions_agree():
    feed, asked = make_corpus(7207, 600, 200)
    cold = edrpipe.Pipeline()
    cold.ingest(feed)
    cold_hits = cold.query(asked)
    first_pass = cold.metrics()["query_ops"]

    warm = edrpipe.Pipeline()
    warm.ingest(feed)
    warm.query(asked)
    second_hits = warm.query(asked)
    second_pass = warm.metrics()["query_ops"] - first_pass

    assert flagged_map(cold_hits) == flagged_map(second_hits), "a warm cache changed the decisions"
    assert second_pass < first_pass, "repeating the same queries cost %d then %d units" % (
        first_pass, second_pass)


def test_index_unit_contract():
    feed, _ = make_corpus(7301, 300, 0)
    forward = index_module.Index()
    for row in feed:
        forward.add(edrpipe.ingest.normalize_record(row))
    backward = index_module.Index()
    for row in reversed(feed):
        backward.add(edrpipe.ingest.normalize_record(row))
    assert forward.entries() == INDEX_KEYS_EXPECT, "expected %d attribute keys, got %d" % (
        INDEX_KEYS_EXPECT, forward.entries())
    assert forward.examine("host", "h999.host") == {"n": 0, "f": 0}
    assert forward.examine("os", "win10")["n"] > 0
    assert forward.dump() == backward.dump(), "the stored model depends on insertion order"
    assert len(forward.dump()) <= BYTES_MAX, "index snapshot %d bytes above %d" % (
        len(forward.dump()), BYTES_MAX)
    restored = index_module.Index.load(forward.dump())
    assert restored.examine("os", "win10") == forward.examine("os", "win10")
    assert restored.prior() == forward.prior()


# ---------------------------------------------------------------- refusal
def test_ingest_unit_contract():
    feed, _ = make_corpus(7401, 40, 0)
    batch = edrpipe.ingest.ingest_batch(feed)
    assert len(batch["accepted"]) == len(feed)
    for record in batch["accepted"]:
        assert record["host"] == record["host"].lower()
        assert record["os"] == record["os"].lower()
        assert record["signature"] == record["signature"].upper()
        assert record["action"] == record["action"].lower()
        assert isinstance(record["risk"], int) and 0 <= record["risk"] <= 100
        assert record["compromised"] in (0, 1)
    refused = edrpipe.ingest.ingest_batch(malformed_rows(24))
    assert len(refused["accepted"]) == 0, "malformed rows were accepted"
    assert len(refused["rejected"]) == 24
    duplicated = feed[:5] + feed[:5]
    twice = edrpipe.ingest.ingest_batch(duplicated)
    assert len(twice["accepted"]) == 5
    assert len(twice["rejected"]) == 5, "repeated identifiers were accepted"


def test_malformed_corpus_leaves_no_state():
    pipe = edrpipe.Pipeline()
    bad = malformed_rows(300)
    result = pipe.ingest(bad)
    assert result["rejected"] == 300
    assert result["accepted"] == 0
    assert pipe.index.entries() == 0, "refused rows entered the model"
    assert len(pipe.snapshot()) <= BYTES_MAX, "a model built from refused rows is not empty"
    feed, _ = make_corpus(7303, 80, 0)
    assert pipe.ingest(feed)["accepted"] == 80
    assert pipe.index.entries() > 0
    assert pipe.index.examine("signature", BAD_C2) == {"n": 0, "f": 0}, (
        "a refused signature code reached the model")


def test_mixed_batch_counts_and_no_pollution():
    feed, _ = make_corpus(7305, 200, 0)
    rows = feed + malformed_rows(40) + feed[:10]
    pipe = edrpipe.Pipeline()
    result = pipe.ingest(rows)
    assert result["accepted"] == 200, "accepted %s of 200" % result["accepted"]
    assert result["rejected"] == 50, "rejected %s of 50" % result["rejected"]
    assert pipe.index.examine("signature", BAD_C2) == {"n": 0, "f": 0}, (
        "a refused signature code reached the model")
    assert pipe.index.examine("action", BAD_C3) == {"n": 0, "f": 0}, (
        "a refused action code reached the model")
    assert pipe.index.entries() == INDEX_KEYS_EXPECT, "index footprint is %d" % pipe.index.entries()


def test_bad_queries_skipped():
    feed, asked = make_corpus(7307, 600, 200)
    pipe = edrpipe.Pipeline()
    pipe.ingest(feed)
    hits = pipe.query(asked[:100] + malformed_rows(30) + asked[100:])
    assert len(hits) == 200, "answered %d of 200 queries" % len(hits)
    assert pipe.metrics().get("queries_rejected", 0) == 30, "refused query count is %s" % (
        pipe.metrics().get("queries_rejected"))


# ---------------------------------------------------------------- repeatability
def test_rejected_queries_do_not_shift_decisions():
    feed, asked = make_corpus(7208, 600, 120)
    truth = truth_of(asked)
    clean = edrpipe.run(feed, asked, truth)
    mixed = edrpipe.run(feed, asked[:20] + malformed_rows(12) + asked[20:], truth)
    assert len(mixed["decisions"]) == len(asked), "refused queries produced decisions"
    assert flagged_map(clean["decisions"]) == flagged_map(mixed["decisions"]), (
        "refused queries shifted the decisions")


def test_shuffled_rows_same_snapshot_and_decisions():
    feed, asked = make_corpus(7309, 400, 120)
    truth = truth_of(asked)
    straight = edrpipe.run(feed, asked, truth)
    shuffled = list(feed)
    random.Random(4242).shuffle(shuffled)
    mixed = edrpipe.run(shuffled, asked, truth)
    assert straight["snapshot"] == mixed["snapshot"], "the stored model depends on row order"
    assert flagged_map(straight["decisions"]) == flagged_map(mixed["decisions"])


def test_report_complete_and_order_independent():
    feed, asked = make_corpus(7311, 600, 200)
    truth = truth_of(asked)
    forward = edrpipe.run(feed, asked, truth)
    backward = edrpipe.run(feed, list(reversed(asked)), truth)
    summary = forward["report"]
    for field in edrpipe.report.FIELDS:
        assert field in summary, "summary is missing %s" % field
    assert "bytes" in summary
    assert summary["bytes"] == len(forward["snapshot"])
    assert summary["queries_answered"] == len(asked)
    assert summary["flagged"] == sum(1 for hit in forward["decisions"] if hit["flag"])
    computed = quality(forward["decisions"], truth)[2]
    assert abs(summary["f1"] - computed) <= 1e-5, "reported f1 %.6f differs from %.6f" % (
        summary["f1"], computed)
    assert summary["digest"] == backward["report"]["digest"], "the digest depends on query order"
    assert flagged_map(forward["decisions"]) == flagged_map(backward["decisions"])


# ---------------------------------------------------------------- tenfold scale
def test_tenfold_scale_costs_and_bytes():
    feed, asked = make_corpus(7101, TENFOLD_ROWS, TENFOLD_QUERIES)
    out = edrpipe.run(feed, asked, truth_of(asked))
    report = out["report"]
    assert report["query_ops"] <= TENFOLD_QUERY_OPS_MAX, "tenfold query work %s above %d" % (
        report["query_ops"], TENFOLD_QUERY_OPS_MAX)
    assert report["ingest_ops"] <= TENFOLD_INGEST_OPS_MAX, "tenfold ingest work %s above %d" % (
        report["ingest_ops"], TENFOLD_INGEST_OPS_MAX)
    assert report["index_ops"] <= TENFOLD_INDEX_OPS_MAX, "tenfold build work %s above %d" % (
        report["index_ops"], TENFOLD_INDEX_OPS_MAX)
    assert report["bytes"] <= TENFOLD_BYTES_MAX, "tenfold snapshot %d bytes above %d" % (
        report["bytes"], TENFOLD_BYTES_MAX)
    f1 = quality(out["decisions"], truth_of(asked))[2]
    assert f1 >= TENFOLD_F1_MIN, "tenfold f1 %.4f below %.2f" % (f1, TENFOLD_F1_MIN)


# ---------------------------------------------------------------- replay order
def test_replay_permutations_are_byte_identical():
    feed, asked = make_corpus(7321, 500, 160)
    truth = truth_of(asked)
    base = edrpipe.run(feed, asked, truth)
    base_map = flagged_map(base["decisions"])
    rng = random.Random(20261209)
    variants = []
    for _ in range(3):
        rows, queries = list(feed), list(asked)
        rng.shuffle(rows)
        rng.shuffle(queries)
        variants.append((rows, queries))
    variants.append((list(reversed(feed)), list(reversed(asked))))
    variants.append((sorted(feed, key=lambda row: row["eid"]),
                     sorted(asked, key=lambda row: row["eid"])))
    for rows, queries in variants:
        got = edrpipe.run(rows, queries, truth)
        assert got["snapshot"] == base["snapshot"], "the stored model depends on replay order"
        assert flagged_map(got["decisions"]) == base_map, "the decisions depend on replay order"
        assert got["report"]["digest"] == base["report"]["digest"], (
            "the digest depends on replay order")


# ---------------------------------------------------------------- duplicate keys and extremes
def test_duplicate_keys_and_extreme_values():
    long_value = "a" * 64
    base = {"eid": "x1", "seen": 1_700_000_000, "host": long_value,
            "os": "win10", "signature": "CLEAN", "action": "exec",
            "risk": 0, "compromised": True}

    def row(**changes):
        merged = dict(base)
        merged.update(changes)
        return merged

    valid = [
        row(),
        row(**{"eid": "x2", "seen": edrpipe.ingest.MAX_SEEN,
               "os": "  " + "win10".upper() + " ", "signature": "CLEAN".lower(),
               "action": "exec".upper(), "risk": 100, "compromised": 1}),
        row(**{"eid": "x3", "host": "b" * 64, "compromised": 0}),
        row(**{"eid": "x" * 64}),
    ]
    batch = edrpipe.ingest.ingest_batch(valid)
    assert batch["rejected"] == [], "well formed extreme rows were refused: %s" % batch["rejected"]
    assert len(batch["accepted"]) == len(valid)
    first = batch["accepted"][0]
    assert first["host"] == long_value
    assert first["os"] == "win10"
    assert first["signature"] == "CLEAN"
    assert first["action"] == "exec"
    assert first["risk"] == 0
    assert first["compromised"] == 1
    assert batch["accepted"][1]["risk"] == 100
    assert batch["accepted"][1]["compromised"] == 1
    assert batch["accepted"][2]["compromised"] == 0

    refused = edrpipe.ingest.ingest_batch([
        row(**{"eid": "x" * 65}),
        row(**{"host": "a" * 65}),
        row(**{"seen": edrpipe.ingest.MAX_SEEN + 1}),
        row(**{"risk": 101}),
        row(**{"risk": -1}),
        row(**{"compromised": 2}),
        row(**{"compromised": "yes"}),
    ])
    assert len(refused["accepted"]) == 0, "out of range values were accepted"
    assert len(refused["rejected"]) == 7, "refused %s of 7 extreme rows" % len(refused["rejected"])

    repeated = edrpipe.ingest.ingest_batch([row(**{"eid": "dup"}), row(**{"eid": "dup"})])
    assert len(repeated["accepted"]) == 1, "a repeated identifier was accepted twice"
    assert len(repeated["rejected"]) == 1
    assert repeated["rejected"][0]["reason"] == "duplicate:eid"

    pipe = edrpipe.Pipeline()
    result = pipe.ingest(valid)
    assert result == {"accepted": 4, "rejected": 0}, result
    assert pipe.index.entries() == 7, "index footprint is %d" % pipe.index.entries()
    assert pipe.index.examine("host", long_value) == {"n": 3, "f": 3}
    assert pipe.index.examine("os", "win10") == {"n": 4, "f": 3}
    assert pipe.index.examine("signature", "CLEAN") == {"n": 4, "f": 3}


# ---------------------------------------------------------------- cache boundaries
def test_cache_capacity_zero_and_one():
    feed, _ = make_corpus(7331, 200, 0)
    idx = index_module.Index()
    for raw in feed:
        idx.add(edrpipe.ingest.normalize_record(raw))
    keys = idx.keys()
    assert len(keys) == INDEX_KEYS_EXPECT, "index has %d keys" % len(keys)
    for capacity in (0, 1):
        cache = edrpipe.cache.Cache(idx, capacity=capacity)
        for family, value in keys[:8]:
            cache.store(family, value, idx.examine(family, value))
        entries = cache.entries()
        assert len(entries) <= 1, "capacity %d store holds %d entries" % (
            capacity, len(entries))
        if entries:
            family, value, n, f = entries[0]
            live = idx.examine(family, value)
            assert (n, f) == (live["n"], live["f"]), (
                "cache disagrees with the index at capacity %d" % capacity)
            meter = {}
            cached = cache.lookup(family, value, meter)
            assert cached == live, "capacity %d returned stale counters" % capacity
            assert meter.get("cache_hits") == 1
        idx.add(edrpipe.ingest.normalize_record(feed[0]))
        assert cache.entries() == [], (
            "capacity %d served counters from before the index grew" % capacity)
        if entries:
            assert cache.lookup(family, value) is None, (
                "capacity %d served a stale entry" % capacity)


# ---------------------------------------------------------------- serialization
def test_serialization_round_trip():
    feed, asked = make_corpus(7341, 300, 120)
    pipe = edrpipe.Pipeline()
    pipe.ingest(feed)
    pipe.query(asked)
    assert pipe.index.entries() == INDEX_KEYS_EXPECT, "index footprint is %d" % pipe.index.entries()
    payload = pipe.index.dump()
    assert len(payload) <= BYTES_MAX, "index serialization is %d bytes above %d" % (
        len(payload), BYTES_MAX)
    restored = index_module.Index.load(payload)
    assert restored.dump() == payload, "serializing a restored index changed the bytes"
    assert restored.entries() == pipe.index.entries()
    assert restored.keys() == pipe.index.keys()
    assert restored.prior() == pipe.index.prior()
    for family, value in pipe.index.keys():
        assert restored.examine(family, value) == pipe.index.examine(family, value)

    entries = pipe.cache.entries()
    assert entries == sorted(entries), "cache serialization follows insertion order"
    forward = edrpipe.cache.Cache(pipe.index, capacity=CACHE_CAPACITY)
    backward = edrpipe.cache.Cache(pipe.index, capacity=CACHE_CAPACITY)
    for family, value, n, f in entries:
        forward.store(family, value, {"n": n, "f": f})
    for family, value, n, f in reversed(entries):
        backward.store(family, value, {"n": n, "f": f})
    assert forward.entries() == backward.entries(), "cache listing depends on write order"
    assert forward.dump() == backward.dump(), "cache serialization depends on write order"


# ---------------------------------------------------------------- refusal state
def test_refused_rows_leave_state_byte_identical():
    pipe = edrpipe.Pipeline()
    feed, asked = make_corpus(7351, 300, 120)
    pipe.ingest(feed)
    first = pipe.query(asked)
    before_snapshot = pipe.snapshot()
    before_entries = pipe.index.entries()
    bad = malformed_rows(300)
    result = pipe.ingest(bad)
    assert result == {"accepted": 0, "rejected": 300}, result
    assert pipe.snapshot() == before_snapshot, "refused rows changed the stored model"
    assert pipe.index.entries() == before_entries, "refused rows changed the index footprint"
    assert pipe.metrics().get("entries") == before_entries
    assert pipe.index.examine("signature", BAD_C2) == {"n": 0, "f": 0}
    assert pipe.index.examine("action", BAD_C3) == {"n": 0, "f": 0}
    second = pipe.query(asked)
    assert flagged_map(second) == flagged_map(first), "refused rows changed later decisions"
    assert pipe.snapshot() == before_snapshot, "a later query saw state growth after refusals"


# ---------------------------------------------------------------- report contract
def test_report_contract_and_totals():
    feed, asked = make_corpus(7361, 400, 150)
    truth = truth_of(asked)
    out = edrpipe.run(feed, asked, truth)
    report = out["report"]
    assert len(edrpipe.report.FIELDS) == 22, "the published field list is not 22 entries"
    assert set(edrpipe.report.FIELDS) <= set(report), "summary is missing published fields"
    assert "bytes" in report
    for name in ("rows_seen", "accepted", "rejected", "queries_seen", "queries_answered",
                 "queries_rejected", "flagged", "true_positives", "false_positives",
                 "false_negatives", "true_negatives", "ingest_ops", "index_ops", "query_ops",
                 "cache_hits", "cache_misses", "index_probes", "entries"):
        assert isinstance(report[name], int) and not isinstance(report[name], bool), (
            "%s is not an int" % name)
        assert report[name] >= 0, "%s is negative" % name
    for name in ("recall", "precision", "f1"):
        assert isinstance(report[name], float), "%s is not a float" % name
        assert 0.0 <= report[name] <= 1.0, "%s is out of range" % name
    assert isinstance(report["digest"], str) and len(report["digest"]) == 64
    int(report["digest"], 16)
    assert report["rows_seen"] == len(feed)
    assert report["accepted"] + report["rejected"] == report["rows_seen"]
    assert report["queries_seen"] == len(asked)
    assert report["queries_answered"] + report["queries_rejected"] == report["queries_seen"]
    assert report["queries_answered"] == len(asked)
    assert report["flagged"] == report["true_positives"] + report["false_positives"]
    assert report["entries"] == INDEX_KEYS_EXPECT, "summary reports %d index entries" % report["entries"]
    assert report["bytes"] == len(out["snapshot"])
    computed = quality(out["decisions"], truth)[2]
    assert abs(report["f1"] - computed) <= 1e-5, "reported f1 %.6f differs from %.6f" % (
        report["f1"], computed)


# ---------------------------------------------------------------- cache/index agreement
def test_cache_eviction_agreement():
    feed, _ = make_corpus(7371, 300, 0)
    idx = index_module.Index()
    for raw in feed:
        idx.add(edrpipe.ingest.normalize_record(raw))
    keys = idx.keys()
    assert len(keys) == INDEX_KEYS_EXPECT, "index has %d keys" % len(keys)
    cache = edrpipe.cache.Cache(idx, capacity=7)
    for family, value in keys[:20]:
        cache.store(family, value, idx.examine(family, value))
    entries = cache.entries()
    assert len(entries) == 7, "a capacity 7 store holds %d entries" % len(entries)
    assert entries == sorted(entries), "cache listing follows insertion order"
    meter = {}
    for family, value, n, f in entries:
        live = idx.examine(family, value)
        assert (n, f) == (live["n"], live["f"]), (
            "cached counters for %s=%s disagree with the index" % (family, value))
        assert cache.lookup(family, value, meter) == live
    assert meter.get("cache_hits") == 7, "an eviction pass produced %s hits" % meter.get("cache_hits")
    idx.add(edrpipe.ingest.normalize_record(feed[0]))
    assert cache.entries() == [], "entries from before the index grew are still listed"
    for family, value in keys[:20]:
        assert cache.lookup(family, value) is None, (
            "cache served counters from before the index grew")


# ---------------------------------------------------------------- malformed matrix
def test_malformed_input_matrix():
    base = {"eid": "mx1", "seen": 1_700_000_000, "host": "h001.host",
            "os": "win10", "signature": "CLEAN", "action": "exec",
            "risk": 88, "compromised": 1}
    cases = [
        (["not", "a", "mapping"], "not-a-mapping"),
        ({key: value for key, value in base.items() if key != "eid"}, "missing:eid"),
        (dict(base, **{"eid": 17}), "bad:eid"),
        (dict(base, **{"eid": "bad id"}), "bad:eid"),
        (dict(base, **{"eid": "x" * 65}), "bad:eid"),
        (dict(base, **{"seen": 0}), "bad:seen"),
        (dict(base, **{"seen": edrpipe.ingest.MAX_SEEN + 1}), "bad:seen"),
        (dict(base, **{"host": 17}), "bad:host"),
        (dict(base, **{"host": "bad value!"}), "bad:host"),
        (dict(base, **{"host": "x" * 65}), "bad:host"),
        (dict(base, **{"os": "unknown"}), "bad:os"),
        (dict(base, **{"signature": "PURPLE"}), "bad:signature"),
        (dict(base, **{"action": "dns-tunnel"}), "bad:action"),
        (dict(base, **{"risk": 101}), "bad:risk"),
        (dict(base, **{"risk": -1}), "bad:risk"),
        (dict(base, **{"compromised": 2}), "bad:compromised"),
        (dict(base, **{"compromised": "yes"}), "bad:compromised"),
    ]
    for raw, label in cases:
        batch = edrpipe.ingest.ingest_batch([raw])
        assert batch["accepted"] == [], "malformed row accepted for %s" % label
        assert len(batch["rejected"]) == 1, "refused %d of 1 malformed row for %s" % (
            len(batch["rejected"]), label)
        reason = batch["rejected"][0].get("reason")
        assert isinstance(reason, str) and reason.strip(), "empty rejection reason for %s" % label
    pipe = edrpipe.Pipeline()
    result = pipe.ingest([raw for raw, _reason in cases])
    assert result == {"accepted": 0, "rejected": len(cases)}, result
    empty = edrpipe.Pipeline()
    assert pipe.snapshot() == empty.snapshot(), "the malformed matrix changed the stored model"
    assert pipe.index.entries() == 0, "the malformed matrix entered the index"


# ---------------------------------------------------------------- noise tiers
def test_hit_quality_low_and_high_noise():
    low_feed, low_asked = make_corpus(7101, LARGE_ROWS, LARGE_QUERIES, noise=0.02)
    low = edrpipe.run(low_feed, low_asked, truth_of(low_asked))
    low_f1 = quality(low["decisions"], truth_of(low_asked))[2]
    assert low_f1 >= F1_LOW_NOISE_MIN, "low-noise f1 %.4f below %.2f" % (low_f1, F1_LOW_NOISE_MIN)
    high_feed, high_asked = make_corpus(7101, LARGE_ROWS, LARGE_QUERIES, noise=0.08)
    high = edrpipe.run(high_feed, high_asked, truth_of(high_asked))
    high_f1 = quality(high["decisions"], truth_of(high_asked))[2]
    assert high_f1 >= F1_HIGH_NOISE_MIN, "high-noise f1 %.4f below %.2f" % (high_f1, F1_HIGH_NOISE_MIN)
