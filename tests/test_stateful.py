import json
from pathlib import Path

from rpf import gen_stateful, stateful

ROOT = Path(__file__).resolve().parent.parent


def _res(spec, backend, msgs, started):
    obs = {}
    for i, _ in enumerate(spec["runs"]):
        obs[str(i)] = {"received": [m for m in msgs if m["to"] == i]}
    return {"spec": spec, "backend": backend, "t0": 1000.0, "scenario": spec["id"],
            "events": [{"run": i, "event": "start", "t": t} for i, t in started.items()], "obs": obs}


def _msgs(frm, to, t_from, t_to, topic="/chatter"):
    return [{"to": to, "topic": topic, "data": f"/x|{topic}|{k}|r{frm}", "tw": 1000.0 + t / 10}
            for k, t in enumerate(range(int(t_from * 10), int(t_to * 10), 2))]


def test_expiry_classes():
    spec = gen_stateful.scenario(0, __import__("random").Random(1))
    spec = {"id": "t", "policies": {"p0": gen_stateful.policy()}, "nodes": gen_stateful.NODES,
            "keystores": [{"id": "k0", "policy": "p0", "at": 0, "valid_for": 10}],
            "runs": [{"node": "talker", "start": 0, "stop": 20, "keystore": "k0"},
                     {"node": "listener", "start": 0, "stop": 20, "keystore": "k0"}]}
    lag = stateful.judge(_res(spec, "fastrtps", _msgs(0, 1, 0, 20), {0: 0, 1: 0}))
    assert lag["classes"].get("EXPIRY_LAG", 0) > 0
    strict = stateful.judge(_res(spec, "cyclonedds", _msgs(0, 1, 0, 10), {0: 0, 1: 0}))
    assert "EXPIRY_LAG" not in strict["classes"] and strict["classes"].get("strict_ok", 0) > 0


def test_generator_reproducible(tmp_path):
    import random
    a = [gen_stateful.scenario(i, random.Random(5))["id"] for i in range(3)]
    b = [gen_stateful.scenario(i, random.Random(5))["id"] for i in range(3)]
    assert a == b
