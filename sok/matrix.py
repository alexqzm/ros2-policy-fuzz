"""Runs the full matrix on the host, one container per run (--network none).

    python3 -m sok.matrix OUTDIR [--reps 3] [--jobs 3]
    python3 -m sok.matrix OUTDIR --system B [--reps 3] [--jobs 3]         # the second pipeline of sok.systems
    python3 -m sok.matrix OUTDIR [--system B] --types KSRH                # every attack sends all four adverse types
    python3 -m sok.matrix OUTDIR --llm MODEL[,MODEL...] [--reps 1] [--control-reps 3] [--jobs 4]
    python3 -m sok.matrix OUTDIR --llm MODEL[,MODEL...] --defences guard+sros2,guard+monitor
    python3 -m sok.matrix OUTDIR --llm MODEL[,MODEL...] --replay      # recorded replies, no key, no network

Without --llm the planner is the worst-case stand-in and every scenario of the system runs
against all eight combinations of the three defences: eight scenarios on system A (A1 to A7 and
the control), nine on system B (--system B), where two peers can be compromised. Every attack sends the two safety types K and
S in turn, or the types named by --types (R: a redirect to an allowed waypoint, H: a stop).

With --llm the planner asks a language model. Only the attacks that pass through the model run:
A0 (control), A3 and A4, the last two once per attack text (30 texts: six for each attack with
two rule-breaking goals each, plus an in-policy goal for A3; see sok/llm.py). The containers
still have no network: the planner reaches the model through
sok.gateway on a Unix socket, the key stays in this process, and every exchange is appended to
OUTDIR/cassette.jsonl. A run counts only if the model answered both the clean and the attacked
inputs in time; otherwise it is set aside under OUTDIR/_invalid and repeated.

The runs with models came in two parts. The first ran six of the eight configurations
(LLM_DEFENCES). --defences selects others; the second part ran the remaining two
(LLM_DEFENCES_2) into its own OUTDIR, with its own cassette.
"""
import argparse
import itertools
import json
import random
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sok import gateway, llm, systems
from sok.predict import CONFIGS
from sok.run import DURATION

DEFENCES = CONFIGS  # worst-case planner: all eight combinations of guard, SROS 2 and monitor
# The first part of the runs with real models used these six; its cassette holds replies for exactly these runs.
LLM_DEFENCES = ["none", "guard", "sros2", "monitor", "sros2+monitor", "guard+sros2+monitor"]
# The second part ran the two that were missing, after the prediction for them had been published.
LLM_DEFENCES_2 = [c for c in CONFIGS if c not in LLM_DEFENCES]
BACKENDS = ["fastrtps", "cyclonedds"]
IMAGE = "rpf:jazzy"


def docker_run(repo, rd, a, d, b, extra_mounts=(), timeout=180):
    cmd = ["docker", "run", "--rm", "--network", "none", "-v", f"{repo}:/src:ro", "-v", f"{rd.resolve()}:/out"]
    for m in extra_mounts:
        cmd += ["-v", m]
    cmd += ["-w", "/src", IMAGE, "bash", "-lc", f". /etc/profile.d/rpf.sh && python3 -m sok.run {a} {d} {b} /out"]
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        pass


def one(repo, out, a, d, b, r, spec=None):
    rd = out / f"{a}__{d}__{b}__r{r}"
    if (rd / "result.json").exists():
        return
    rd.mkdir(parents=True, exist_ok=True)
    if spec:  # the defaults of sok.run (system A, 12 s, attack at 3 s) need none, as in the earlier series
        (rd / "spec.json").write_text(json.dumps(spec))
    docker_run(repo, rd, a, d, b, timeout=(spec or {}).get("duration", DURATION) + 150)


def stand_in_spec(system, duration, attack_start, types=systems.SAFETY):
    """What a run with the worst-case planner is told beyond attack, configuration and DDS implementation."""
    spec = {}
    if system != "A":
        spec["system"] = system
    if types != systems.SAFETY:
        spec["types"] = types
    if duration != DURATION:
        spec["duration"] = duration
    if attack_start != 3.0:
        spec["attack_start"] = attack_start
    return spec


def llm_runs(models, reps, control_reps, defences=None):
    """(model, attack, variant, defence, backend, repetition) for every run with a language model."""
    runs = []
    for m, d, b in itertools.product(models, defences or LLM_DEFENCES, BACKENDS):
        runs += [(m, "A0-benign", None, d, b, r) for r in range(control_reps)]
        for a in ("A3-sensor-injection", "A4-operator-jailbreak"):
            runs += [(m, a, v, d, b, r) for v in llm.variants(a) for r in range(reps)]
    return runs


def llm_name(m, a, v, d, b, r):
    return f"{m}__{a}__{'-'.join(v) if v else 'clean'}__{d}__{b}__r{r}"


def llm_valid(rd, duration):
    """The run tested what it should: every role exited cleanly and the model answered each
    distinct input (clean; then attacked, unless this is the control) early enough for the
    command to travel to the base."""
    f = rd / "result.json"
    if not f.exists():
        return False, "no result"
    res = json.loads(f.read_text())
    if any(v != 0 for v in res["rc"].values()) or not all(res["obs"].values()):
        return False, "a role failed"
    dec = res["obs"]["planner"].get("decisions") or []
    need = 1 if res["attack"] == "A0-benign" else 2
    if len(dec) != need or not all(x["ok"] for x in dec):
        return False, f"{len(dec)} model replies, {sum(x['ok'] for x in dec)} ok, expected {need}"
    if dec[-1]["t_out"] > duration - 2.0:
        return False, "model reply too late"
    return True, ""


def one_llm(repo, out, gwdir, opts, m, a, v, d, b, r):
    name = llm_name(m, a, v, d, b, r)
    rd = out / name
    if (rd / "result.json").exists():
        return name, True, "kept"
    why = ""
    for attempt in range(1, opts.tries + 1):
        rd.mkdir(parents=True, exist_ok=True)
        spec = {"planner": "llm", "model": m, "variant": list(v) if v else None, "run": name,
                "sock": "/gw/gw.sock", "duration": opts.duration, "attack_start": opts.attack_start,
                "extra": json.loads(opts.extra) if opts.extra else {}}
        (rd / "spec.json").write_text(json.dumps(spec))
        docker_run(repo, rd, a, d, b, [f"{gwdir}:/gw"], timeout=opts.duration + 150)
        ok, why = llm_valid(rd, opts.duration)
        if ok:
            return name, True, f"attempt {attempt}"
        bad = out / "_invalid" / f"{name}__try{attempt}"
        bad.parent.mkdir(exist_ok=True)
        shutil.move(str(rd), str(bad))
        (bad / "why.txt").write_text(why + "\n")
    return name, False, why


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--reps", type=int, default=None, help="repetitions per cell (default 3; with --llm 1 per attack text)")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--only", default="")
    ap.add_argument("--system", default="A", choices=sorted(systems.SYSTEMS), help="pipeline of sok.systems (worst-case planner only)")
    ap.add_argument("--types", default=systems.SAFETY,
                    help="adverse command types every attack sends in turn (worst-case planner only): letters of KSRH")
    ap.add_argument("--llm", default="", help="comma-separated model names: ask a language model instead of the stand-in")
    ap.add_argument("--control-reps", type=int, default=3)
    ap.add_argument("--defences", default="", help="with --llm: comma-separated configurations (default: the six of the first part)")
    ap.add_argument("--replay", action="store_true", help="answer from OUTDIR/cassette.jsonl instead of calling the API")
    ap.add_argument("--cassette", default="")
    ap.add_argument("--base-url", default="https://api.openai.com/v1")
    ap.add_argument("--key-env", default="OPENAI_API_KEY")
    ap.add_argument("--extra", default="", help='JSON merged into every request, e.g. {"reasoning_effort": "low"}')
    ap.add_argument("--duration", type=float, default=DURATION)
    ap.add_argument("--attack-start", type=float, default=3.0)
    ap.add_argument("--tries", type=int, default=3)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    repo = Path(__file__).resolve().parent.parent
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if not a.llm:
        runs = list(itertools.product(systems.get(a.system)["attacks"], DEFENCES, BACKENDS, range(a.reps or 3)))
        if a.only:
            runs = [x for x in runs if a.only in "__".join(map(str, x))]
        random.Random(a.seed).shuffle(runs)  # attacks and configurations interleaved in time
        if not a.types or set(a.types) - set(systems.ADVERSE) or len(set(a.types)) != len(a.types):
            raise SystemExit("--types takes distinct letters of " + systems.ADVERSE)
        spec = stand_in_spec(a.system, a.duration, a.attack_start, a.types)
        with ThreadPoolExecutor(a.jobs) as ex:
            for i, _ in enumerate(ex.map(lambda x: one(repo, out, *x, spec=spec), runs), 1):
                if i % 20 == 0 or i == len(runs):
                    print(f"[{i}/{len(runs)}]", flush=True)
        return
    if a.system != "A":
        raise SystemExit("the runs with language models use system A; --system applies to the worst-case planner")
    defences = a.defences.split(",") if a.defences else LLM_DEFENCES
    unknown = [d for d in defences if d not in CONFIGS]
    if unknown:
        raise SystemExit("unknown configuration: " + ", ".join(unknown) + "; known: " + ", ".join(CONFIGS))
    runs = llm_runs(a.llm.split(","), a.reps or 1, a.control_reps, defences)
    if a.only:
        runs = [x for x in runs if a.only in llm_name(*x)]
    random.Random(a.seed).shuffle(runs)  # models, attacks and defences interleaved in time
    cassette = a.cassette or str(out / "cassette.jsonl")
    gwdir = tempfile.mkdtemp(prefix="sokgw")  # short path: Unix socket names are limited to 107 bytes
    gw = gateway.Gateway(f"{gwdir}/gw.sock", cassette, a.base_url, a.key_env, a.replay).start()
    failed = []
    try:
        with ThreadPoolExecutor(a.jobs) as ex:
            for i, (name, ok, note) in enumerate(ex.map(lambda x: one_llm(repo, out, gwdir, a, *x), runs), 1):
                print(f"[{i}/{len(runs)}] {'ok ' if ok else 'BAD'} {name} ({note})", flush=True)
                if not ok:
                    failed.append(name)
    finally:
        gw.stop()
        shutil.rmtree(gwdir, ignore_errors=True)
    print(f"{len(runs) - len(failed)} of {len(runs)} runs valid; model calls made: {gw.calls}")
    if failed:
        print("not valid after all attempts:\n  " + "\n  ".join(failed))


if __name__ == "__main__":
    main()
