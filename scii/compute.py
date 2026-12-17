"""SCII of every ROS 2 Jazzy package from the leaf labels (scii/labels.py).

The index itself is computed by the SCII engine of the method (scii_engine.py),
which is not part of this repository: pass its path with --engine or SCII_ENGINE.
The only change to the engine's graph is the leaf config_faithful in the
configuration domain (weight class "config", not critical); --no-faithful
drops it to reproduce the original graph.

Outputs (in OUTDIR): scores.jsonl (one line per package, rmw scenario and
mapping), summary.json, and whatif.json (which leaves would have to hold for the
gate to accept, split by who can supply the evidence).

usage: python3 -m scii.compute LABELS.jsonl OUTDIR [--engine PATH] [--theta 0.85]
"""
import argparse, contextlib, importlib.util, io, itertools, json, os, random, statistics, sys, tempfile
from collections import Counter
from pathlib import Path

from scii.labels import RMW

# Who can supply the evidence for a leaf.
CONSUMER = {"build_reprod", "branch_protect", "code_review", "commit_signed", "transitive_aud"}
DEPLOYER = {"secure_boot", "param_baseline", "config_signed", "config_faithful"}
PUBLISHER = {"deps_pinned", "deps_slsa", "build_isolated", "actions_pinned", "artifact_slsa"}


def load_engine(path):
    argv = sys.argv
    sys.argv = ["scii_engine", "--out", tempfile.mkdtemp(prefix="scii-engine-")]
    try:
        spec = importlib.util.spec_from_file_location("scii_engine", path)
        m = importlib.util.module_from_spec(spec)
        with contextlib.redirect_stdout(io.StringIO()):
            spec.loader.exec_module(m)
    finally:
        sys.argv = argv
    return m


def with_faithful(m, on):
    m.LEAFMETA.pop("config_faithful", None)
    if on:
        m.LEAFMETA["config_faithful"] = dict(domain="config", wkey="config", crit=False,
                                              label="Enforced policy matches the signed policy")


def assignment(labels, rmw, mapping):
    a = dict(labels)
    for leaf, (v, _) in RMW[rmw].items():
        a[leaf] = v
    a["fw_signature"] = 1 if mapping == "apt" else 0
    return a


def score(m, a, theta):
    rl, ru, g = m.scii(a)
    return rl, ru, g, m.decision(rl, ru, theta)


def min_flips(m, a, theta, allowed):
    """Smallest set of leaves among `allowed` (not already 1) whose setting to 1 gives Accept."""
    cand = sorted(l for l in allowed if l in m.LEAFMETA and a.get(l) != 1)
    for k in range(len(cand) + 1):
        for s in itertools.combinations(cand, k):
            b = dict(a, **{l: 1 for l in s})
            if score(m, b, theta)[3] == "Accept":
                return list(s)
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("labels")
    ap.add_argument("outdir")
    ap.add_argument("--engine", default=os.environ.get("SCII_ENGINE"))
    ap.add_argument("--theta", type=float, default=None)
    ap.add_argument("--no-faithful", action="store_true")
    ap.add_argument("--seed", type=int, default=20261217)
    a = ap.parse_args(argv)
    if not a.engine:
        sys.exit("pass --engine or set SCII_ENGINE")
    m = load_engine(a.engine)
    theta = a.theta if a.theta is not None else m.THETA
    with_faithful(m, not a.no_faithful)
    rows = [json.loads(l) for l in open(a.labels)]
    out = Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)
    summary = {"theta": theta, "packages": len(rows), "faithful_leaf": not a.no_faithful,
               "weights": m.W, "scenarios": {}}
    whatif = {}
    with open(out / "scores.jsonl", "w") as f:
        for mapping in ("apt", "strict"):
            for rmw in RMW:
                res = []
                vectors = Counter()
                for r in rows:
                    asg = assignment(r["labels"], rmw, mapping)
                    rl, ru, g, dec = score(m, asg, theta)
                    res.append((rl, ru, g, dec))
                    vectors[json.dumps(asg, sort_keys=True)] += 1
                    f.write(json.dumps({"package": r["package"], "rmw": rmw, "mapping": mapping,
                                        "RL": round(rl, 6), "RU": round(ru, 6), "gamma": round(g, 6),
                                        "decision": dec}) + "\n")
                key = f"{mapping}/{rmw}"
                rus = [x[1] for x in res]
                summary["scenarios"][key] = {
                    "decisions": dict(Counter(x[3] for x in res)),
                    "RU_median": statistics.median(rus), "RU_max": max(rus), "RU_min": min(rus),
                    "RL_max": max(x[0] for x in res),
                    "gamma_median": statistics.median(x[2] for x in res),
                    "distinct_label_vectors": len(vectors)}
                # what would have to change, per distinct label vector
                w = []
                for vec, n in vectors.most_common():
                    asg = json.loads(vec)
                    consumer_best = dict(asg, **{l: 1 for l in CONSUMER if l in m.LEAFMETA})
                    w.append({"packages": n,
                              "RU": round(score(m, asg, theta)[1], 4),
                              "RU_consumer_best": round(score(m, consumer_best, theta)[1], 4),
                              "decision_consumer_best": score(m, consumer_best, theta)[3],
                              "min_flips_any": min_flips(m, asg, theta, CONSUMER | DEPLOYER | PUBLISHER),
                              "min_flips_publisher_after_consumer": min_flips(m, consumer_best, theta, PUBLISHER | DEPLOYER)})
                whatif[key] = w
    # one-at-a-time weight sensitivity (+-20 %) on the apt mapping
    base_w = dict(m.W)
    sens = {}
    for wk in base_w:
        for factor in (0.8, 1.2):
            m.W.clear(); m.W.update(base_w); m.W[wk] = min(1.0, base_w[wk] * factor)
            changed = 0
            for rmw in RMW:
                for r in rows:
                    asg = assignment(r["labels"], rmw, "apt")
                    m.W.clear(); m.W.update(base_w)
                    d0 = score(m, asg, theta)[3]
                    m.W[wk] = min(1.0, base_w[wk] * factor)
                    changed += score(m, asg, theta)[3] != d0
            sens[f"{wk}x{factor}"] = changed
    m.W.clear(); m.W.update(base_w)
    summary["weight_sensitivity_decision_changes"] = sens
    json.dump(summary, open(out / "summary.json", "w"), indent=1, sort_keys=True)
    json.dump(whatif, open(out / "whatif.json", "w"), indent=1, sort_keys=True)
    print(json.dumps(summary["scenarios"], indent=1))


if __name__ == "__main__":
    main()
