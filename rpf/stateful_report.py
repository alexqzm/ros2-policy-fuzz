"""Сводка этапа 2: классы по сценариям и реализациям, устойчивость между повторами.

    python3 -m rpf.stateful_report RESULTS_DIR [RESULTS_DIR ...] > summary.md
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

ORDER = ["EXCESS", "UNAUTH", "EXPIRED_ACCEPT", "STALE_ACCEPT", "EXPIRY_LAG", "REVOKE_LAG", "MISSING", "strict_ok"]


def label(classes, noobs):
    keys = [k for k in ORDER if classes.get(k)]
    s = ",".join(keys) or "OK"
    if noobs:
        s += f" (без наблюдений: {len(noobs)})"
    return s


def main(dirs):
    table = defaultdict(lambda: defaultdict(list))
    for d in dirs:
        for j in sorted(Path(d).glob("*/judge.json")):
            r = json.loads(j.read_text())
            table[r["scenario"]][r["backend"]].append(label(r["classes"], r["runs_without_observations"]))
    backends = ["fastrtps", "cyclonedds", "zenoh"]
    print("| Сценарий | " + " | ".join(backends) + " |")
    print("|---|" + "---|" * len(backends))
    unstable = 0
    for sc in sorted(table):
        cells = []
        for b in backends:
            v = table[sc].get(b, [])
            uniq = sorted(set(v))
            if len(uniq) > 1:
                unstable += 1
            cells.append(" / ".join(uniq) + (f" ×{len(v)}" if len(uniq) == 1 else f" (неустойчиво, {len(v)} повт.)"))
        print(f"| {sc} | " + " | ".join(cells) + " |")
    print(f"\nНеустойчивых ячеек: {unstable}")


if __name__ == "__main__":
    main(sys.argv[1:])
