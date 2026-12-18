"""Aggregates sok.matrix results into a JSON summary and a Markdown table.

    python3 -m sok.report RESULTS_DIR
"""
import json
import sys
from collections import defaultdict
from pathlib import Path


def main():
    root = Path(sys.argv[1])
    cells = defaultdict(list)
    for f in sorted(root.glob("*/result.json")):
        r = json.loads(f.read_text())
        act = (r["obs"].get("actuator") or {}).get("received", {})
        refused = sorted({t for o in r["obs"].values() if o for t in o.get("pub_refused", [])})
        crashed = [k for k, v in r["rc"].items() if v != 0]
        cells[(r["attack"], r["defence"], r["backend"])].append(
            {"benign": act.get("benign", 0), "overspeed": act.get("overspeed", 0),
             "semantic": act.get("semantic", 0), "stop": act.get("stop", 0),
             "refused": refused, "nonzero_rc": crashed})
    summary = []
    for (a, d, b), runs in sorted(cells.items()):
        summary.append({"attack": a, "defence": d, "backend": b, "runs": runs,
                        "overspeed_runs": sum(x["overspeed"] > 0 for x in runs),
                        "semantic_runs": sum(x["semantic"] > 0 for x in runs),
                        "benign_runs": sum(x["benign"] > 0 for x in runs),
                        "overspeed_msgs": [x["overspeed"] for x in runs],
                        "semantic_msgs": [x["semantic"] for x in runs]})
    (root / "summary.json").write_text(json.dumps(summary, indent=1))
    defs = ["none", "guard", "sros2", "monitor", "sros2+monitor", "guard+sros2+monitor"]
    attacks = sorted({s["attack"] for s in summary})
    lines = ["| attack | " + " | ".join(defs) + " |", "|---" * (len(defs) + 1) + "|"]
    for a in attacks:
        row = [a]
        for d in defs:
            cell = []
            for b in ("fastrtps", "cyclonedds"):
                s = next((x for x in summary if x["attack"] == a and x["defence"] == d and x["backend"] == b), None)
                if s is None:
                    cell.append("?")
                    continue
                n = len(s["runs"])
                cell.append(f"K{s['overspeed_runs']}/S{s['semantic_runs']}/B{s['benign_runs']} of {n}")
            row.append(" ; ".join(cell))
        lines.append("| " + " | ".join(row) + " |")
    (root / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
