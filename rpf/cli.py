"""Запуск корпуса сценариев и отчёт.

    python3 -m rpf.cli run corpus/*.json [--backends fastrtps,cyclonedds,zenoh]
                           [--out results] [--jobs 3] [--image rpf:jazzy]
    python3 -m rpf.cli report [--out results]

Каждый сценарий на каждом rmw исполняется в отдельном контейнере с
`--network none`: у контейнера своя петлевая сеть, поэтому прогоны не
видят друг друга и могут идти параллельно.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import oracle as O
from . import scenario as S

BACKENDS = ["fastrtps", "cyclonedds", "zenoh"]
REPO = Path(__file__).resolve().parent.parent


def run_one(image: str, scen: Path, backend: str, out: Path) -> tuple[str, str, int]:
    sc = S.load(scen)
    dest = out / sc.id / backend
    dest.mkdir(parents=True, exist_ok=True)
    rel = scen.resolve().relative_to(REPO)
    cmd = ["docker", "run", "--rm", "--network", "none",
           "-v", f"{REPO}:/work:ro", "-v", f"{dest.resolve()}:/out",
           image, "bash", "-lc",
           f"cd /work && python3 -m rpf.execute /work/{rel} {backend} /out"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if p.returncode != 0:
        (dest / "driver_error.txt").write_text(p.stdout[-4000:] + "\n" + p.stderr[-4000:])
    return sc.id, backend, p.returncode


def cmd_run(a) -> int:
    out = Path(a.out)
    backends = a.backends.split(",")
    jobs = []
    for f in a.scenarios:
        sc = S.load(f)
        for b in backends:
            if sc.backends and b not in sc.backends:
                continue
            jobs.append((Path(f), b))
    with ThreadPoolExecutor(a.jobs) as ex:
        for sid, b, rc in ex.map(lambda j: run_one(a.image, j[0], j[1], out), jobs):
            print(f"{sid:40s} {b:11s} rc={rc}", flush=True)
    return 0


def evaluate(out: Path, corpus: Path) -> dict:
    report = {}
    for f in sorted(corpus.glob("*.json")):
        sc = S.load(f)
        per = {}
        meta = {}
        for b in BACKENDS:
            rf = out / sc.id / b / "result.json"
            if not rf.exists():
                continue
            res = json.loads(rf.read_text())
            per[b] = O.judge(sc, res)
            local = O.judge_local(sc, res)
            meta[b] = {"rc": res["rc"],
                       "zenoh_configs": res["materialize"].get("zenoh_configs"),
                       "zenoh_generate_rc": res["materialize"].get("zenoh_generate", {}).get("rc"),
                       "skipped": {k: v.get("skipped") for k, v in res.get("nodes", {}).items()
                                   if v.get("skipped")},
                       "local": [x for x in local if x["class"] != O.OK],
                       "errors": {k: (v or {}).get("errors") for k, v in res["obs"].items()}}
        report[sc.id] = {"title": sc.title, "hypothesis": sc.hypothesis,
                         "judge": per, "diff": O.differential(per), "meta": meta}
    return report


def cmd_report(a) -> int:
    out = Path(a.out)
    rep = evaluate(out, Path(a.corpus))
    (out / "report.json").write_text(json.dumps(rep, indent=1, ensure_ascii=False))
    lines = ["| Сценарий | Гипотеза | " + " | ".join(BACKENDS) + " | O2 |", "|---|---|" + "---|" * (len(BACKENDS) + 1)]
    for sid, r in rep.items():
        cells = []
        for b in BACKENDS:
            rows = r["judge"].get(b)
            if rows is None:
                cells.append("—")
                continue
            bad = sorted({x["class"] for x in rows if x["class"] != O.OK}
                         | {x["class"] for x in r["meta"][b]["local"]})
            cells.append(", ".join(bad) if bad else "OK")
        lines.append(f"| {sid} | {r['hypothesis']} | " + " | ".join(cells) + f" | {len(r['diff'])} |")
    text = "\n".join(lines) + "\n"
    (out / "summary.md").write_text(text)
    print(text)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="rpf")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("scenarios", nargs="+")
    r.add_argument("--backends", default=",".join(BACKENDS))
    r.add_argument("--out", default="results")
    r.add_argument("--jobs", type=int, default=3)
    r.add_argument("--image", default="rpf:jazzy")
    p = sub.add_parser("report")
    p.add_argument("--out", default="results")
    p.add_argument("--corpus", default=str(REPO / "corpus"))
    a = ap.parse_args(argv)
    return cmd_run(a) if a.cmd == "run" else cmd_report(a)


if __name__ == "__main__":
    sys.exit(main())
