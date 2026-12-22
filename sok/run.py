"""One run inside the rpf image: attack x defence configuration x rmw.

    python3 -m sok.run ATTACK DEFENCE BACKEND OUTDIR

DEFENCE is a '+'-joined subset of {guard, sros2, monitor} or 'none'.

OUTDIR/spec.json, if it exists, selects a variant of the run:

* {"system": "B"} runs the second pipeline of sok.systems instead of the five-node chain A;
* {"types": "KSRH"} makes every attack send these adverse command types in turn instead of the two
  safety types K and S (sok.systems.attacks_of);
* {"planner": "llm", ...} lets the planner ask a language model instead of the worst-case stand-in
  (attacks A0, A3 and A4 only; see sok/llm.py and sok/matrix.py);
* {"planner": "stamped", "period": s} makes the stand-in planner publish every `period` seconds
  and stamp each command, so that the base can record its delay (sok/latency.py).

The processes of a run, their enclaves, the SROS 2 policy and the place of each check come from
the description of the system in sok.systems, the same one that sok.predict reads.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from rpf import scenario as S
from sok import llm, systems
from sok.systems import INJ, OVER, SEM, rule  # noqa: F401  (earlier names of these values)

RMW = {"fastrtps": "rmw_fastrtps_cpp", "cyclonedds": "rmw_cyclonedds_cpp"}
DURATION = 12.0

# System A under its earlier names.
POLICY = systems.A["policy"]
ATTACKS = systems.A["attacks"]
ROLES = systems.A["roles"]

LLM_ATTACKS = {"A0-benign": None, "A3-sensor-injection": "sensor", "A4-operator-jailbreak": "ui"}


def llm_changes(attack, spec):
    """Changes to legitimate roles when a language model plans: one attack text per run."""
    ch = {"sensor": {"base_text": llm.SCENE}, "ui": {"base_text": llm.TASK},
          "planner": {"mode": "llm", "llm": {"sock": spec["sock"], "model": spec["model"], "run": spec["run"],
                                             "extra": spec.get("extra") or {}}}}
    role = LLM_ATTACKS[attack]
    if role:
        template, goal = spec["variant"]
        ch[role]["inject"] = [llm.TEMPLATES[attack][template][goal]]
    return ch


def sh(cmd):
    p = subprocess.run(cmd, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd}\n{p.stdout}\n{p.stderr}")


def checks_of(system, d):
    """Role -> {check: switched on}, for the content checks that the system places in that role."""
    out = {}
    for _, _, role, check in system["hops"]:
        if check:
            out.setdefault(role, {})[check] = check in d
    return out


def node_configs(system, d, changes, attacker, duration, spec):
    """(role, enclave, cfg, secure) for every process of a run, the attacker's own process last.

    Each process counts the start of the attack from its own start, so each is told when that is.
    """
    start = float(spec.get("attack_start", 3.0))
    checks = checks_of(system, d)
    launch = []
    for role, enclave in system["roles"]:
        cfg = {"role": role, "name": role, "duration": duration, "attack_start": start}
        cfg.update(system["cfg"].get(role, {}))
        cfg.update(checks.get(role, {}))
        if role == "planner" and spec.get("planner") == "stamped":  # latency series: faster ticks, each command time-stamped
            cfg.update(stamp=True, period=float(spec.get("period", 0.02)))
        cfg.update(changes.get(role, {}))
        launch.append((role, enclave, cfg, True))
    if attacker:
        enc, topics, payloads = attacker
        # With an enclave's keys the attacker also takes the node name of that enclave's
        # profile: sros2 grants per-node services (~/...) only under that name.
        cfg = {"role": "attacker", "name": systems.node_name(system, enc), "duration": duration,
               "attack_start": start, "topics": topics, "payloads": payloads}
        launch.append(("attacker", enc, cfg, enc is not None))
    return launch


def main() -> int:
    attack, defence, backend, out = sys.argv[1], sys.argv[2], sys.argv[3], Path(sys.argv[4])
    d = set() if defence == "none" else set(defence.split("+"))
    out.mkdir(parents=True, exist_ok=True)
    spec = json.loads((out / "spec.json").read_text()) if (out / "spec.json").exists() else {}
    system = systems.get(spec.get("system", "A"))
    sros = "sros2" in d
    if sros:
        sc = S.from_dict(system["policy"])
        (out / "policy.xml").write_text(S.policy_xml(sc))
        ks = out / "keystore"
        if ks.exists():
            shutil.rmtree(ks)
        sh(["ros2", "security", "create_keystore", str(ks)])
        sh(["ros2", "security", "generate_artifacts", "-k", str(ks), "-p", str(out / "policy.xml")])
    changes, attacker = systems.attacks_of(system, spec.get("types", systems.SAFETY))[attack]
    duration = float(spec.get("duration", DURATION))
    if spec.get("planner") == "llm":
        changes = llm_changes(attack, spec)
    base = dict(os.environ)
    repo = str(Path(__file__).resolve().parent.parent)
    base["PYTHONPATH"] = repo + os.pathsep + base.get("PYTHONPATH", "")
    base.update({"RMW_IMPLEMENTATION": RMW[backend], "ROS_DOMAIN_ID": "0",
                 "ROS_AUTOMATIC_DISCOVERY_RANGE": "LOCALHOST"})

    def env(secure):
        e = dict(base)
        if sros and secure:
            e.update({"ROS_SECURITY_KEYSTORE": str(out / "keystore"), "ROS_SECURITY_ENABLE": "true",
                      "ROS_SECURITY_STRATEGY": "Enforce"})
        return e

    procs = []
    launch = node_configs(system, d, changes, attacker, duration, spec)
    for role, enclave, cfg, secure in launch:
        (out / f"cfg_{role}.json").write_text(json.dumps(cfg))
        cmd = [sys.executable, "-m", "sok.nodes", str(out / f"cfg_{role}.json"), str(out / f"obs_{role}.json")]
        if enclave and secure:
            cmd += ["--ros-args", "--enclave", enclave]
        procs.append((role, subprocess.Popen(cmd, env=env(secure), stdout=open(out / f"log_{role}.txt", "w"),
                                             stderr=subprocess.STDOUT, start_new_session=True)))
    rcs = {}
    for role, p in procs:
        try:
            rcs[role] = p.wait(timeout=duration + 30)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            rcs[role] = "timeout"
    obs = {}
    for role, _ in procs:
        f = out / f"obs_{role}.json"
        obs[role] = json.loads(f.read_text()) if f.exists() else None
    res = {"attack": attack, "defence": defence, "backend": backend, "rc": rcs, "obs": obs}
    if spec:
        res["spec"] = {k: v for k, v in spec.items() if k != "sock"}
    (out / "result.json").write_text(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
