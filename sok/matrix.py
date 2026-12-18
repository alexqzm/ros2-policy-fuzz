"""Runs the full matrix on the host, one container per run (--network none).

    python3 -m sok.matrix OUTDIR [--reps 3] [--jobs 3]
"""
import argparse
import itertools
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sok.run import ATTACKS

DEFENCES = ["none", "guard", "sros2", "monitor", "sros2+monitor", "guard+sros2+monitor"]
BACKENDS = ["fastrtps", "cyclonedds"]


def one(repo, out, a, d, b, r):
    rd = out / f"{a}__{d}__{b}__r{r}"
    if (rd / "result.json").exists():
        return
    rd.mkdir(parents=True, exist_ok=True)
    subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{repo}:/src:ro",
                    "-v", f"{rd.resolve()}:/out", "-w", "/src", "rpf:jazzy", "bash", "-lc",
                    f". /etc/profile.d/rpf.sh && python3 -m sok.run {a} {d} {b} /out"],
                   capture_output=True, text=True, timeout=180)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    repo = Path(__file__).resolve().parent.parent
    out = Path(a.out)
    runs = list(itertools.product(ATTACKS, DEFENCES, BACKENDS, range(a.reps)))
    if a.only:
        runs = [x for x in runs if a.only in "__".join(map(str, x))]
    with ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(lambda x: one(repo, out, *x), runs))


if __name__ == "__main__":
    main()
