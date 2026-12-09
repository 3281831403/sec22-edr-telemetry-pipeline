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
