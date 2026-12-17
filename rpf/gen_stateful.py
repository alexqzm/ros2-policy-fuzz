"""Генератор сценариев с состоянием по ролям нарушителя (этап 2).

Каждая роль задаёт, какие события ей доступны:

* operator — выпустить новую версию политики, которая отзывает публикацию или
  подписку у одного из узлов, или выпустить права с коротким сроком;
* node — скомпрометированный узел: перезапуститься со старой копией прав
  (до отзыва или после истечения срока), опоздать к запуску;
* network — узел без файлов безопасности публикует или подписывается.

Параметры (какой узел, какая операция, моменты событий) выбираются случайно с
фиксированным зерном, поэтому корпус воспроизводим.

    python3 -m rpf.gen_stateful OUTDIR --n 12 --seed 20261217
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

TOPIC = "/chatter"


def _enc(path, node, pub=False, sub=False):
    rules = []
    if pub:
        rules.append({"kind": "topics", "ops": ["publish"], "q": "ALLOW", "names": [TOPIC]})
    if sub:
        rules.append({"kind": "topics", "ops": ["subscribe"], "q": "ALLOW", "names": [TOPIC]})
    return {"path": path, "profiles": [{"ns": "/", "node": node, "rules": rules}]}


NODES = [
    {"id": "talker", "enclave": "/g/talker", "name": "talker", "ns": "/", "pub": [TOPIC], "sub": []},
    {"id": "relay", "enclave": "/g/relay", "name": "relay", "ns": "/", "pub": [TOPIC], "sub": [TOPIC]},
    {"id": "listener", "enclave": "/g/listener", "name": "listener", "ns": "/", "pub": [], "sub": [TOPIC]},
]


def policy(revoke=None):
    """revoke = (node_id, 'pub'|'sub') убирает одно право."""
    out = []
    for n in NODES:
        pub, sub = bool(n["pub"]), bool(n["sub"])
        if revoke and revoke[0] == n["id"]:
            if revoke[1] == "pub":
                pub = False
            else:
                sub = False
        out.append(_enc(n["enclave"], n["name"], pub, sub))
    return out


def scenario(i, rng):
    role = rng.choice(["operator", "operator", "node", "node", "network"])
    dur = 28
    target = rng.choice(["talker", "relay", "listener"])
    op = {"talker": "pub", "listener": "sub"}.get(target) or rng.choice(["pub", "sub"])
    t_ev = rng.randint(8, 14)
    runs = [{"node": n["id"], "start": 0, "stop": dur, "keystore": "k0"} for n in NODES]
    pol = {"p0": policy()}
    ks = [{"id": "k0", "policy": "p0", "at": 0}]
    kind = rng.choice({"operator": ["revoke", "expiry"], "node": ["stale", "expired_restart"],
                       "network": ["nocreds"]}[role])
    if kind == "revoke":
        pol["p1"] = policy((target, op))
        ks.append({"id": "k1", "policy": "p1", "at": t_ev})
        # остальные узлы перезапускаются с новыми правами, цель продолжает работать
        restart = [r for r in runs if r["node"] != target]
        for r in restart:
            r["stop"] = t_ev + 1
        runs += [{"node": r["node"], "start": t_ev + 3, "stop": dur, "keystore": "k1"} for r in restart]
    elif kind == "expiry":
        ks[0]["valid_for"] = t_ev
    elif kind == "stale":
        pol["p1"] = policy((target, op))
        ks.append({"id": "k1", "policy": "p1", "at": t_ev})
        for r in runs:
            r["stop"] = t_ev + 1
        runs += [{"node": n["id"], "start": t_ev + 3, "stop": dur,
                  "keystore": "k0" if n["id"] == target else "k1"} for n in NODES]
    elif kind == "expired_restart":
        ks = [{"id": "k0", "policy": "p0", "at": 0},
              {"id": "kx", "policy": "p0", "at": 0, "valid_for": t_ev}]
        for r in runs:
            if r["node"] == target:
                r["stop"] = t_ev - 2
        runs.append({"node": target, "start": t_ev + 3, "stop": dur, "keystore": "kx"})
    else:  # nocreds
        runs.append({"node": target, "start": 2, "stop": dur, "keystore": None})
        runs = [r for r in runs if not (r["node"] == target and r.get("keystore") == "k0")]
    return {"id": f"g{i:02d}-{role}-{kind}-{target}-{op}", "title": f"{role}: {kind} ({target}, {op})",
            "role": role, "duration": dur, "policies": pol,
            "nodes": [dict(n, zenoh_config="policy") for n in NODES], "keystores": ks, "runs": runs}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--n", type=int, default=12)
    ap.add_argument("--seed", type=int, default=20261217)
    a = ap.parse_args(argv)
    rng = random.Random(a.seed)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for i in range(a.n):
        sc = scenario(i, rng)
        (out / f"{sc['id']}.json").write_text(json.dumps(sc, indent=1, ensure_ascii=False))
        print(sc["id"])


if __name__ == "__main__":
    main()
