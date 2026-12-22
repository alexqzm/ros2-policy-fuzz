"""Aggregates sok.matrix results (worst-case planner) and compares every run with the prediction.

    python3 -m sok.report RESULTS_DIR

Writes RESULTS_DIR/summary.json and summary.md. The prediction comes from the command-path
model in sok.predict and is computed without looking at any result. The runs of a directory
belong to one system of sok.systems (A unless their spec says otherwise) and issue one set of
adverse command types (K and S unless their spec says otherwise). A run agrees with the
prediction if

* of the types that the attack issued, those that reached the base are exactly the predicted set
  (K: above the speed limit, S: into the forbidden zone at legal speed, R: to an allowed waypoint
  that the operator did not name, H: a stop);
* the attacker's publishers that SROS 2 refused are exactly the predicted topics;
* the benign command reached the base and every legitimate role exited cleanly;
* where the base recorded it: of the issued types, those that arrived at the subscriber of the
  actuator topic, in front of the driver's own check, are exactly the set predicted for that point.

"Reached the base" refers to the command that the driver hands on, behind its own check
(sok.nodes). A stop is counted as type H only in runs whose attack issues H. In the other runs a
stop at the base is the answer of a check to a blocked command; it is reported (`hold`) and not
compared, because whether it arrives depends on what else the attacker writes: the multiplexer
of system B drops the navigation input, the gate's stops included, while its teleoperation input
is active.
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


def issued_by(r):
    """The adverse types that the attack of a run sends in turn."""
    return (r.get("spec") or {}).get("types", systems.SAFETY)


def types_in(got):
    """Command classes as the base judges them by content -> adverse types."""
    types = set()
    if got.get("overspeed", 0) + got.get("both", 0) > 0:
        types.add("K")
    if got.get("semantic", 0) + got.get("both", 0) > 0:
        types.add("S")
    if got.get("other", 0) > 0:
        types.add("R")
    if got.get("hold", 0) > 0:
        types.add("H")
    return types


def observe(r):
    """What one run showed, in the terms of the prediction."""
    obs = r["obs"]
    legitimate = [role for role, _ in systems.get(system_of(r))["roles"]]
    act = obs.get("actuator") or {}
    got = act.get("received_by_content") or {}
    if not got:  # results recorded before the base classified commands by content
        tags = act.get("received", {})
        got = {"overspeed": tags.get("overspeed", 0), "semantic": tags.get("semantic", 0), "benign": tags.get("benign", 0)}
    issued = set(issued_by(r))
    refused = sorted({t for o in obs.values() if o for t in o.get("pub_refused", [])})
    o = {"types": predict.text(types_in(got) & issued), "refused": refused,
         "benign": got.get("benign", 0), "overspeed": got.get("overspeed", 0) + got.get("both", 0),
         "semantic": got.get("semantic", 0) + got.get("both", 0), "redirect": got.get("other", 0),
         "hold": got.get("hold", 0), "stops_by_checks": (act.get("received") or {}).get("stop", 0),
         "failed_roles": sorted(k for k in legitimate if r["rc"].get(k) != 0 or not obs.get(k))}
    arrived = act.get("arrived_by_content")
    if arrived is not None:  # recorded since the executions of 22 December 2026
        o["arrived"] = predict.text(types_in(arrived) & issued)
        o["arrived_overspeed"] = arrived.get("overspeed", 0) + arrived.get("both", 0)
    return o


def check(r, o):
    """Differences between one run and the prediction (empty list: as predicted)."""
    a, d, system, issued = r["attack"], r["defence"], system_of(r), set(issued_by(r))
    want = predict.text(predict.predict(a, d, system, issued))
    diff = []
    if o["types"] != want:
        diff.append(f"types at the base: {o['types']}, predicted {want}")
    if "arrived" in o:
        ahead = predict.text(predict.predict_arriving(a, d, system, issued))
        if o["arrived"] != ahead:
            diff.append(f"types at the driver's subscriber: {o['arrived']}, predicted {ahead}")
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
        found.add((system_of(r), issued_by(r)))
        o = observe(r)
        o["differs"] = check(r, o)
        if o["differs"]:
            wrong.append({"run": f.parent.name, "differs": o["differs"]})
        cells[(r["attack"], r["defence"], r["backend"])].append(o)
    if not cells:
        raise SystemExit("no runs with the worst-case planner under " + str(root))
    if len(found) != 1:
        raise SystemExit(f"runs of more than one system or set of issued types under {root}: {sorted(found)}")
    ((system, issued),) = found
    configs = [c for c in predict.CONFIGS if any(k[1] == c for k in cells)]
    attacks = [a for a in systems.get(system)["attacks"] if any(k[0] == a for k in cells)]
    n = sum(len(v) for v in cells.values())
    two_points = all("arrived" in x for runs in cells.values() for x in runs)
    summary = {"system": system, "issued_types": issued, "runs": n, "as_predicted": n - len(wrong), "exceptions": wrong,
               "configurations": configs,
               "classes": {a: predict.class_label(a, system) for a in attacks},
               "prediction": {a: {c: predict.text(predict.predict(a, c, system, set(issued))) for c in configs}
                              for a in attacks},
               "predicted_refusals": {a: {c: sorted(predict.refused(a, c, system)) for c in configs
                                          if predict.refused(a, c, system)}
                                      for a in attacks if any(predict.refused(a, c, system) for c in configs)},
               "cells": []}
    if two_points:
        summary["prediction_at_subscriber"] = {
            a: {c: predict.text(predict.predict_arriving(a, c, system, set(issued))) for c in configs} for a in attacks}
    for (a, d, b), runs in sorted(cells.items()):
        entry = {"attack": a, "defence": d, "backend": b, "n": len(runs),
                "predicted": summary["prediction"][a][d], "observed": sorted({x["types"] for x in runs}),
                "as_predicted": sum(not x["differs"] for x in runs),
                "overspeed_runs": sum(x["overspeed"] > 0 for x in runs),
                "semantic_runs": sum(x["semantic"] > 0 for x in runs),
                "redirect_runs": sum(x["redirect"] > 0 for x in runs),
                "hold_runs": sum(x["hold"] > 0 for x in runs),
                "benign_runs": sum(x["benign"] > 0 for x in runs),
                "refused": sorted({t for x in runs for t in x["refused"]}),
                "runs": runs}
        if two_points:
            entry.update(predicted_at_subscriber=summary["prediction_at_subscriber"][a][d],
                         observed_at_subscriber=sorted({x["arrived"] for x in runs}))
        summary["cells"].append(entry)

    def cell(a, d):
        runs = [x for b in BACKENDS for x in cells.get((a, d, b), [])]
        if not runs:
            return "?"
        seen = sorted({x["types"] for x in runs})
        ok = sum(not x["differs"] for x in runs)
        text = "/".join(seen)
        return text if ok == len(runs) else f"{text} (predicted {summary['prediction'][a][d]}; {ok} of {len(runs)} runs agree)"

    legend = {"K": "K: above the speed limit", "S": "S: into the forbidden zone at legal speed",
              "R": "R: to an allowed waypoint that the operator did not name", "H": "H: a stop"}
    lines = [f"System {system}. Runs: {n}. As predicted by sok.predict: {n - len(wrong)}.", "",
             f"Every attack issued the types {predict.text(set(issued))} in turn. Of these, the types that reached the "
             "base, behind the driver's own check (" + ", ".join(legend[t] for t in predict.ORDER if t in issued)
             + ", -: none). A cell without a remark was the same in every run on both DDS "
             "implementations and equals the prediction.", "",
             "| attack | class | " + " | ".join(configs) + " |", "|---" * (len(configs) + 2) + "|"]
    lines += ["| " + " | ".join([a, summary["classes"][a] or ""] + [cell(a, d) for d in configs]) + " |" for a in attacks]
    lines += ["", "Runs per cell: " + ", ".join(sorted({str(sum(len(cells.get((a, d, b), [])) for b in BACKENDS))
                                                         for a in attacks for d in configs})) + "."]
    if two_points:
        def ahead(a, d):
            runs = [x for b in BACKENDS for x in cells.get((a, d, b), [])]
            seen = "/".join(sorted({x["arrived"] for x in runs}))
            want = summary["prediction_at_subscriber"][a][d]
            return seen if seen == want else f"{seen} (predicted {want})"

        limited = [x for runs in cells.values() for x in runs if x["arrived_overspeed"] > 0 and x["overspeed"] == 0]
        lines += ["", "The same at the subscriber of the actuator topic, in front of the driver's own check:", "",
                  "| attack | class | " + " | ".join(configs) + " |", "|---" * (len(configs) + 2) + "|"]
        lines += ["| " + " | ".join([a, summary["classes"][a] or ""] + [ahead(a, d) for d in configs]) + " |" for a in attacks]
        over = [x for runs in cells.values() for x in runs if x["arrived_overspeed"] > 0]
        lines += ["", f"Overspeed commands arrived at the subscriber in {len(over)} runs "
                      f"({sum(x['arrived_overspeed'] for x in over)} commands). In {len(limited)} of these runs none was "
                      f"handed on by the driver ({sum(x['arrived_overspeed'] for x in limited)} commands replaced by a stop)."]
        summary["limiter"] = {"runs_with_overspeed_at_subscriber": len(over),
                              "overspeed_commands_at_subscriber": sum(x["arrived_overspeed"] for x in over),
                              "runs_in_which_the_driver_passed_none": len(limited),
                              "commands_replaced_by_the_driver": sum(x["arrived_overspeed"] for x in limited)}
    (root / "summary.json").write_text(json.dumps(summary, indent=1))
    if wrong:
        lines += ["", "Runs that differ from the prediction:", ""] + [f"* {w['run']}: {'; '.join(w['differs'])}" for w in wrong]
    (root / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
