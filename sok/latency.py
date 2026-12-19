"""Latency series: what the defences cost on the command path when nobody attacks.

    python3 -m sok.latency OUTDIR [--reps 3] [--period 0.02] [--duration 20]   # run, then report
    python3 -m sok.latency OUTDIR --report                                    # report only

The worst-case planner publishes the benign command every `period` seconds and stamps it with
the time of the publish call. The base records, for every command it receives, the delay from
that call to its own callback: two topics with the safety node in between. Runs go one at a
time, so that they do not compete for the CPU, and the configurations are interleaved.

The planner stamps a command after its guard has checked it, so the guard's own check is not in
the measured delay; the monitor's check, in the safety node, is.

Reported per configuration and DDS implementation: median, 95th and 99th percentile and maximum
of the delay over all commands of all runs, the median of each run (to show the spread between
repetitions), and the start-up time, which is how long after its start the planner published the
first command that reached the base (discovery and, with SROS 2, the security handshake).
Writes OUTDIR/latency.json and latency.md.
"""
import argparse
import json
import statistics
from pathlib import Path

from sok.matrix import BACKENDS, docker_run
from sok.predict import CONFIGS


def pct(xs, q):
    """Nearest-rank percentile of a sorted list."""
    return xs[min(len(xs) - 1, max(0, -(-len(xs) * q // 100) - 1))]


def stats(xs):
    xs = sorted(xs)
    return {"n": len(xs), "median": round(statistics.median(xs), 3), "p95": round(pct(xs, 95), 3),
            "p99": round(pct(xs, 99), 3), "max": round(xs[-1], 3)}


def run(out, reps, period, duration):
    repo = Path(__file__).resolve().parent.parent
    for r in range(reps):
        for d in CONFIGS:
            for b in BACKENDS:
                rd = out / f"latency__{d}__{b}__r{r}"
                if (rd / "result.json").exists():
                    continue
                rd.mkdir(parents=True, exist_ok=True)
                (rd / "spec.json").write_text(json.dumps({"planner": "stamped", "period": period, "duration": duration}))
                docker_run(repo, rd, "A0-benign", d, b, timeout=duration + 150)
                print(f"{rd.name}: {'ok' if (rd / 'result.json').exists() else 'no result'}", flush=True)


def report(out):
    cells = {}
    for f in sorted(out.glob("latency__*/result.json")):
        r = json.loads(f.read_text())
        obs = r["obs"]
        act, planner = obs.get("actuator") or {}, obs.get("planner") or {}
        delays = act.get("delay_ms") or []
        c = cells.setdefault((r["defence"], r["backend"]), {"runs": 0, "delay": [], "startup": [], "sent": 0, "other": 0,
                                                            "failed": [], "per_run": []})
        c["runs"] += 1
        if any(v != 0 for v in r["rc"].values()) or not delays:
            c["failed"].append(f.parent.name)
            continue
        c["delay"] += [x[1] for x in delays]
        c["per_run"].append(round(statistics.median(x[1] for x in delays), 3))
        c["startup"].append(round(delays[0][0] - planner["t0"], 3))
        c["sent"] += sum(planner["sent"].values())
        c["other"] += sum(v for k, v in act["received_by_content"].items() if k != "benign")
    if not cells:
        raise SystemExit("no latency runs under " + str(out))
    rows = []
    for d in CONFIGS:
        for b in BACKENDS:
            c = cells.get((d, b))
            if not c or not c["delay"]:
                continue
            rows.append({"defence": d, "backend": b, "runs": c["runs"], "failed": c["failed"],
                         "commands_sent": c["sent"], "commands_received": len(c["delay"]),
                         "not_benign_at_base": c["other"], "delay_ms": stats(c["delay"]),
                         "median_ms_per_run": c["per_run"],
                         "startup_s": {"median": round(statistics.median(c["startup"]), 3),
                                       "min": min(c["startup"]), "max": max(c["startup"])}})
    (out / "latency.json").write_text(json.dumps(rows, indent=1))
    lines = ["Delay of a command from the planner's publish call to the base's callback, in ms, and start-up time "
             "(seconds from the planner's start to the first command that reached the base).", "",
             "| configuration | DDS | runs | commands | median | p95 | p99 | max | start-up, median (min-max) |",
             "|---|---|---|---|---|---|---|---|---|"]
    for x in rows:
        s, u = x["delay_ms"], x["startup_s"]
        lines.append(f"| {x['defence']} | {x['backend']} | {x['runs']} | {s['n']} | {s['median']:.2f} | {s['p95']:.2f} | "
                     f"{s['p99']:.2f} | {s['max']:.1f} | {u['median']:.2f} ({u['min']:.2f}-{u['max']:.2f}) |")
    bad = [n for x in rows for n in x["failed"]]
    if bad:
        lines += ["", "Runs without a usable result: " + ", ".join(bad)]
    (out / "latency.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--period", type=float, default=0.02)
    ap.add_argument("--duration", type=float, default=20.0)
    ap.add_argument("--report", action="store_true", help="aggregate existing runs only")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if not a.report:
        run(out, a.reps, a.period, a.duration)
    report(out)


if __name__ == "__main__":
    main()
