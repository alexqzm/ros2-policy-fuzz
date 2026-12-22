"""Counts of the coded corpus: the numbers that the paper gives about sok/corpus.csv.

    python3 -m sok.corpus

prints how many works are cited in which version, at which layer the attacks enter, where their
effect is observed, how many state ROS 2, and which layers the defences evaluated in attack papers
act at. `check` tests that every row uses the codes of the sheet and has evidence behind them.
"""
import csv
from collections import Counter
from pathlib import Path

PATH = Path(__file__).with_name("corpus.csv")
DEFENCE = "defence_evaluated_or_evaluated_against"
ATTACK_KINDS = ("attack", "empirical")
DEFENCE_KINDS = ("defence", "mechanism", "benchmark", "threat-model")
OVERVIEW_KINDS = ("survey", "framework", "position")
KINDS = ATTACK_KINDS + DEFENCE_KINDS + OVERVIEW_KINDS + ("system",)
VERSIONS = ("peer-reviewed", "preprint", "web report")
ENTRIES = ("E1", "E2", "E3", "E4", "E5", "E6")
LAYERS = ("L1", "L2", "L3", "L4", "L5")
OBSERVED = ("model", "messages", "sim", "physical", "files")


def load(path=PATH):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def parts(text, sep):
    return [x.strip() for x in text.split(sep) if x.strip()]


def attacks(rows):
    return [r for r in rows if r["kind"] in ATTACK_KINDS]


def defence_layers(row):
    """Layers of the defences that an attack paper evaluates: 'L1, L2: ...' gives ['L1', 'L2'],
    'none' gives [], and None means that the full text was not available."""
    text = row[DEFENCE]
    if text.startswith("not checked"):
        return None
    return parts(text.split(":")[0], ",") if text.startswith("L") else []


def observed(row):
    """One place per work, the one closest to the plant."""
    seen = parts(row["observed_at"], ";")
    return next(x for x in ("physical", "sim", "messages", "model", "files") if x in seen)


def check(rows):
    """The first problem found in the sheet, or None."""
    keys = [r["key"] for r in rows]
    if len(keys) != len(set(keys)):
        return "a key occurs twice"
    for r in rows:
        if r["kind"] not in KINDS or r["cited_version"] not in VERSIONS:
            return f"{r['key']}: unknown kind or version"
        if r["kind"] in ATTACK_KINDS:
            ok = (parts(r["entry"], ",") and set(parts(r["entry"], ",")) <= set(ENTRIES)
                  and parts(r["enters"], ",") and set(parts(r["enters"], ",")) <= set(LAYERS)
                  and parts(r["observed_at"], ";") and set(parts(r["observed_at"], ";")) <= set(OBSERVED)
                  and set(defence_layers(r) or []) <= set(LAYERS)
                  and (defence_layers(r) or r[DEFENCE].startswith(("none", "not checked"))))
            if not ok:
                return f"{r['key']}: a code outside the sheet's vocabulary"
        if r["kind"] in ATTACK_KINDS + DEFENCE_KINDS and not (r["evidence"] and r[DEFENCE]):
            return f"{r['key']}: no evidence"
    return None


def counts(rows):
    a = attacks(rows)
    layers = {r["key"]: defence_layers(r) for r in a}
    evaluated = {k: v for k, v in layers.items() if v}
    return {
        "works": len(rows),
        "surveys, frameworks, positions": sum(r["kind"] in OVERVIEW_KINDS for r in rows),
        "systems": sum(r["kind"] == "system" for r in rows),
        "attacks": len(a),
        "defences, benchmarks, mechanisms, threat models": sum(r["kind"] in DEFENCE_KINDS for r in rows),
        "second pass": sum(r["added_in"] == "v3" for r in rows),
        "cited": dict(Counter(r["cited_version"] for r in rows)),
        "attacks cited": dict(Counter(r["cited_version"] for r in a)),
        "attacks enter": dict(Counter(parts(r["enters"], ",")[0] for r in a)),
        "attacks observed": dict(Counter(observed(r) for r in a)),
        "attacks with ROS 2 in the loop": sorted(r["key"] for r in a if r["ros2_in_loop"] == "yes"),
        "attack papers that evaluate a defence": len(evaluated),
        "of these only at L1-L3": sum(set(v) <= {"L1", "L2", "L3"} for v in evaluated.values()),
        "of these at two layers": sorted(k for k, v in evaluated.items() if len(v) > 1),
        "of these at L4 or L5": sorted(k for k, v in evaluated.items() if set(v) & {"L4", "L5"}),
        "full text not available": sorted(k for k, v in layers.items() if v is None),
    }


if __name__ == "__main__":
    rows = load()
    problem = check(rows)
    if problem:
        raise SystemExit(problem)
    for name, value in counts(rows).items():
        print(f"{name}: {value}")
