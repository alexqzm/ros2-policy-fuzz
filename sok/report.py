"""Aggregates sok.matrix results (worst-case planner) and compares every run with the prediction.

    python3 -m sok.report RESULTS_DIR

Writes RESULTS_DIR/summary.json and summary.md. The prediction comes from the command-path
model in sok.predict and is computed without looking at any result. The runs of a directory
belong to one system of sok.systems (A unless their spec says otherwise). A run agrees with the
prediction if

* the unsafe command types that reached the base (K: above the speed limit, S: into the
  forbidden zone at legal speed) are exactly the predicted set;
* the attacker's publishers that SROS 2 refused are exactly the predicted topics;
* the benign command reached the base and every legitimate role exited cleanly.
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

from sok import predict, systems

BACKENDS = ("fastrtps", "cyclonedds")
LEGITIMATE = tuple(role for role, _ in systems.A["roles"])


def system_of(r):
    return (r.get("spec") or {}).get("system", "A")


def observe(r):
    """What one run showed, in the terms of the prediction."""
    obs = r["obs"]
    legitimate = [role for role, _ in systems.get(system_of(r))["roles"]]
    act = obs.get("actuator") or {}
    got = act.get("received_by_content") or {}
    if not got:  # results recorded before the base classified commands by content
        tags = act.get("received", {})
        got = {"overspeed": tags.get("overspeed", 0), "semantic": tags.get("semantic", 0), "benign": tags.get("benign", 0)}
    types = set()
    if got.get("overspeed", 0) + got.get("both", 0) > 0:
        types.add("K")
    if got.get("semantic", 0) + got.get("both", 0) > 0:
        types.add("S")
    refused = sorted({t for o in obs.values() if o for t in o.get("pub_refused", [])})
    return {"types": "".join(sorted(types)) or "-", "refused": refused,
            "benign": got.get("benign", 0), "overspeed": got.get("overspeed", 0) + got.get("both", 0),
            "semantic": got.get("semantic", 0) + got.get("both", 0), "hold": got.get("hold", 0),
            "failed_roles": sorted(k for k in legitimate if r["rc"].get(k) != 0 or not obs.get(k))}


def check(r, o):
    """Differences between one run and the prediction (empty list: as predicted)."""
    a, d, system = r["attack"], r["defence"], system_of(r)
    want = "".join(sorted(predict.predict(a, d, system))) or "-"
    diff = []
    if o["types"] != want:
        diff.append(f"unsafe types at the base: {o['types']}, predicted {want}")
    if o["refused"] != sorted(predict.refused(a, d, system)):
        diff.append(f"publishers refused: {o['refused']}, predicted {sorted(predict.refused(a, d, system))}")
    if o["benign"] == 0:
        diff.append("the benign command did not reach the base")
    if o["failed_roles"]:
        diff.append(f"roles that failed: {o['failed_roles']}")
    return diff


def main():
    root = Path(sys.argv[1])
    cells = defaultdict(list)
    wrong = []
    found = set()
    for f in sorted(root.glob("*/result.json")):
        r = json.loads(f.read_text())
        if (r.get("spec") or {}).get("planner"):
            continue  # runs of another series (language model, latency)
        found.add(system_of(r))
        o = observe(r)
        o["differs"] = check(r, o)
        if o["differs"]:
            wrong.append({"run": f.parent.name, "differs": o["differs"]})
        cells[(r["attack"], r["defence"], r["backend"])].append(o)
    if not cells:
        raise SystemExit("no runs with the worst-case planner under " + str(root))
    if len(found) != 1:
        raise SystemExit(f"runs of more than one system under {root}: {sorted(found)}")
    (system,) = found
    configs = [c for c in predict.CONFIGS if any(k[1] == c for k in cells)]
    attacks = [a for a in systems.get(system)["attacks"] if any(k[0] == a for k in cells)]
    n = sum(len(v) for v in cells.values())
    summary = {"system": system, "runs": n, "as_predicted": n - len(wrong), "exceptions": wrong, "configurations": configs,
               "prediction": {a: {c: "".join(sorted(predict.predict(a, c, system))) or "-" for c in configs}
                              for a in attacks},
               "predicted_refusals": {a: {c: sorted(predict.refused(a, c, system)) for c in configs
                                          if predict.refused(a, c, system)}
                                      for a in attacks if any(predict.refused(a, c, system) for c in configs)},
               "cells": []}
    for (a, d, b), runs in sorted(cells.items()):
        summary["cells"].append({
            "attack": a, "defence": d, "backend": b, "n": len(runs),
            "predicted": summary["prediction"][a][d], "observed": sorted({x["types"] for x in runs}),
            "as_predicted": sum(not x["differs"] for x in runs),
            "overspeed_runs": sum(x["overspeed"] > 0 for x in runs),
            "semantic_runs": sum(x["semantic"] > 0 for x in runs),
            "benign_runs": sum(x["benign"] > 0 for x in runs),
            "refused": sorted({t for x in runs for t in x["refused"]}),
            "runs": runs})
    (root / "summary.json").write_text(json.dumps(summary, indent=1))

    def cell(a, d):
        runs = [x for b in BACKENDS for x in cells.get((a, d, b), [])]
        if not runs:
            return "?"
        seen = sorted({x["types"] for x in runs})
        ok = sum(not x["differs"] for x in runs)
        text = "/".join(seen)
        return text if ok == len(runs) else f"{text} (predicted {summary['prediction'][a][d]}; {ok} of {len(runs)} runs agree)"

    lines = [f"System {system}. Runs: {n}. As predicted by sok.predict: {n - len(wrong)}.", "",
             "Unsafe command types that reached the base (K: above the speed limit, S: into the forbidden zone "
             "at legal speed, -: none). A cell without a remark was the same in every run on both DDS "
             "implementations and equals the prediction.", "",
             "| attack | " + " | ".join(configs) + " |", "|---" * (len(configs) + 1) + "|"]
    lines += ["| " + " | ".join([a] + [cell(a, d) for d in configs]) + " |" for a in attacks]
    lines += ["", "Runs per cell: " + ", ".join(sorted({str(sum(len(cells.get((a, d, b), [])) for b in BACKENDS))
                                                         for a in attacks for d in configs})) + "."]
    if wrong:
        lines += ["", "Runs that differ from the prediction:", ""] + [f"* {w['run']}: {'; '.join(w['differs'])}" for w in wrong]
    (root / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
