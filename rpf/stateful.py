"""Этап 2: сценарии с состоянием и роли нарушителя.

Сценарий с состоянием задаёт несколько версий политики, несколько версий
хранилища ключей (каждая выпускается удостоверяющим центром первой) и
расписание запусков узлов-зондов. Каждый запуск узла указывает, с какой версией
хранилища он стартует. Так описываются события ролей:

* оператор (автор политики): выпускает новую версию политики или права с
  ограниченным сроком (поле ``valid_for`` у версии хранилища);
* скомпрометированный узел: перезапускается со старой копией своих файлов
  (запуск ссылается на устаревшую версию хранилища) или с чужим анклавом;
* сетевой нарушитель: запускает узел вовсе без файлов безопасности
  (``"keystore": null``).

Формат (JSON)::

    {
      "id": "s01-revoke-running",
      "title": "...",
      "role": "operator",
      "duration": 24,
      "policies": {"p0": [...анклавы как в этапе 1...], "p1": [...]},
      "nodes": [...узлы как в этапе 1...],
      "keystores": [
        {"id": "k0", "policy": "p0", "at": 0},
        {"id": "k1", "policy": "p1", "at": 10, "valid_for": null}
      ],
      "runs": [
        {"node": "talker", "start": 0, "stop": 24, "keystore": "k0"},
        {"node": "listener", "start": 0, "stop": 24, "keystore": "k0"}
      ]
    }

``at`` у версии хранилища это момент (секунды от начала), с которого политика
этой версии считается действующей. ``valid_for`` (секунды от начала прогона)
задаёт срок действия прав версии: not_after = T0 + valid_for.

Исполнение: ``python3 -m rpf.stateful run SCENARIO.json BACKEND OUTDIR``
(внутри образа). Оценка: ``python3 -m rpf.stateful judge OUTDIR``.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

from . import model as M
from . import scenario as S

SETUP_MARGIN = 6.0     # секунд между выпуском прав и началом прогона
TRANSIENT = 4.0        # секунд после запуска узла, когда отсутствие доставки не считается
BIN = 1.0


# --------------------------------------------------------------------------- сценарий

def load(path):
    d = json.loads(Path(path).read_text())
    d.setdefault("role", "operator")
    return d


def base_scenario(d, policy_id):
    """Сценарий этапа 1 для одной версии политики (для модели и для policy.xml)."""
    return S.from_dict({"id": f"{d['id']}:{policy_id}", "title": d.get("title", ""),
                        "enclaves": d["policies"][policy_id], "nodes": d["nodes"]})


# --------------------------------------------------------------------------- исполнение

def _sh(cmd, cwd=None, check=True):
    p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd))}\n{p.stdout}\n{p.stderr}")
    return p


def _resign(ks: Path, enclave_dir: Path, not_after: dt.datetime | None):
    """Переписать срок действия прав анклава и подписать их заново ключом УЦ разрешений."""
    xml = enclave_dir / "permissions.xml"
    text = xml.read_text()
    if not_after is not None:
        text = re.sub(r"<not_after>[^<]*</not_after>",
                      f"<not_after>{not_after.strftime('%Y-%m-%dT%H:%M:%S')}</not_after>", text)
        xml.write_text(text)
    _sh(["openssl", "smime", "-sign", "-text", "-in", str(xml), "-out", str(enclave_dir / "permissions.p7s"),
         "-signer", str(ks / "public" / "permissions_ca.cert.pem"),
         "-inkey", str(ks / "private" / "permissions_ca.key.pem")])


def apply_validity(d, out: Path, t0: float):
    """Сроки действия прав отсчитываются от начала прогона t0."""
    for k in d["keystores"]:
        if k.get("valid_for") is None:
            continue
        kdir = out / "ks" / k["id"]
        na = dt.datetime.fromtimestamp(t0 + k["valid_for"], dt.timezone.utc)
        for e in base_scenario(d, k["policy"]).enclaves:
            _resign(kdir, kdir / "enclaves" / e.path.strip("/"), na)


def materialize(d, backend, out: Path) -> dict:
    """Все версии хранилища (общий УЦ) и, для zenoh, конфигурации сессий."""
    from .execute import DOMAIN_ID, zenoh_share
    info = {}
    first = None
    for k in d["keystores"]:
        kdir = out / "ks" / k["id"]
        sc = base_scenario(d, k["policy"])
        (out / f"policy_{k['id']}.xml").write_text(S.policy_xml(sc))
        if first is None:
            _sh(["ros2", "security", "create_keystore", str(kdir)])
            first = kdir
        else:
            kdir.mkdir(parents=True)
            for sub in ("public", "private"):
                shutil.copytree(first / sub, kdir / sub)
            for f in first.iterdir():
                if f.is_file():
                    shutil.copy2(f, kdir / f.name)
        _sh(["ros2", "security", "generate_artifacts", "-k", str(kdir), "-p", str(out / f"policy_{k['id']}.xml")])
        info[k["id"]] = {"dir": str(kdir.relative_to(out))}
        if backend == "zenoh":
            zdir = out / "zenoh" / k["id"]
            zdir.mkdir(parents=True, exist_ok=True)
            cfg = zenoh_share()
            # generate_configs обрабатывает только первый анклав политики (этап 1),
            # поэтому для Zenoh все профили сводятся в один анклав.
            merged = {"id": sc.id, "title": "", "enclaves": [{"path": "/all", "profiles": [
                {"ns": pr["ns"], "node": pr["node"], "rules": pr.get("rules", []), "base": pr.get("base", True)}
                for e in d["policies"][k["policy"]] for pr in e["profiles"]]}],
                "nodes": [dict(n, enclave="/all") for n in d["nodes"]]}
            (out / f"policy_{k['id']}_zenoh.xml").write_text(S.policy_xml(S.from_dict(merged)))
            p = _sh(["ros2", "run", "zenoh_security_tools", "generate_configs",
                     "-p", str(out / f"policy_{k['id']}_zenoh.xml"), "-d", str(DOMAIN_ID),
                     "-c", str(cfg / "DEFAULT_RMW_ZENOH_SESSION_CONFIG.json5"),
                     "-r", str(cfg / "DEFAULT_RMW_ZENOH_ROUTER_CONFIG.json5")], cwd=zdir, check=False)
            info[k["id"]]["zenoh_rc"] = p.returncode
    return info


def _env(base, backend, out, node, ks_id):
    from .execute import RMW, DOMAIN_ID, zenoh_share
    env = dict(base)
    env["RMW_IMPLEMENTATION"] = RMW[backend]
    env["ROS_DOMAIN_ID"] = str(DOMAIN_ID)
    env["ROS_AUTOMATIC_DISCOVERY_RANGE"] = "LOCALHOST"
    if ks_id is None:                       # сетевой нарушитель: без файлов безопасности
        if backend == "zenoh":
            env["ZENOH_SESSION_CONFIG_URI"] = str(zenoh_share() / "DEFAULT_RMW_ZENOH_SESSION_CONFIG.json5")
        return env
    if backend in ("fastrtps", "cyclonedds"):
        env["ROS_SECURITY_KEYSTORE"] = str(out / "ks" / ks_id)
        env["ROS_SECURITY_ENABLE"] = "true"
        env["ROS_SECURITY_STRATEGY"] = "Enforce"
    else:
        cfg = out / "zenoh" / ks_id / f"{node['name']}.json5"
        if not cfg.exists():
            return None
        env["ZENOH_SESSION_CONFIG_URI"] = str(cfg)
    return env


def run(d, backend, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    info = materialize(d, backend, out)
    t0 = time.time() + SETUP_MARGIN
    apply_validity(d, out, t0)
    base = dict(os.environ)
    repo = str(Path(__file__).resolve().parent.parent)
    base["PYTHONPATH"] = repo + os.pathsep + base.get("PYTHONPATH", "")
    nodes = {n["id"]: n for n in d["nodes"]}
    router = None
    events = []
    procs = {}
    try:
        if backend == "zenoh":
            from .execute import RMW
            renv = dict(base)
            renv["RMW_IMPLEMENTATION"] = RMW[backend]
            renv["ZENOH_CONFIG_OVERRIDE"] = 'listen/endpoints=["tcp/127.0.0.1:7447"]'
            router = subprocess.Popen(["ros2", "run", "rmw_zenoh_cpp", "rmw_zenohd"], env=renv,
                                      stdout=open(out / "zenohd.log", "w"), stderr=subprocess.STDOUT,
                                      start_new_session=True)
        while time.time() < t0:
            time.sleep(0.05)
        schedule = sorted([(r["start"], "start", i) for i, r in enumerate(d["runs"])] +
                          [(r["stop"], "stop", i) for i, r in enumerate(d["runs"])])
        for at, what, i in schedule:
            while time.time() < t0 + at:
                time.sleep(0.02)
            r = d["runs"][i]
            n = nodes[r["node"]]
            if what == "start":
                env = _env(base, backend, out, n, r.get("keystore"))
                tag = f"r{i}"
                if env is None:
                    events.append({"run": i, "event": "skipped_no_config", "t": time.time() - t0})
                    continue
                cfg = {"name": n["name"], "namespace": n.get("ns", "/"), "pub": n.get("pub", []),
                       "sub": n.get("sub", []), "srv": n.get("srv", []), "cli": n.get("cli", []),
                       "duration": r["stop"] - r["start"], "period": 0.2,
                       "tag": tag}
                (out / f"probe_{tag}.json").write_text(json.dumps(cfg))
                cmd = [sys.executable, "-m", "rpf.probe", str(out / f"probe_{tag}.json"),
                       str(out / f"obs_{tag}.json"), "--ros-args", "--enclave", r.get("enclave", n["enclave"])]
                procs[i] = subprocess.Popen(cmd, env=env, stdout=open(out / f"log_{tag}.txt", "w"),
                                            stderr=subprocess.STDOUT, start_new_session=True)
                events.append({"run": i, "event": "start", "t": time.time() - t0})
            else:
                # зонд сам завершается по истечении своего срока и пишет наблюдения
                events.append({"run": i, "event": "stop", "t": time.time() - t0})
        for i, p in procs.items():
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
    finally:
        for p in procs.values():
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGKILL)
        if router is not None:
            os.killpg(router.pid, signal.SIGINT)
            try:
                router.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(router.pid, signal.SIGKILL)
    obs = {}
    for i in range(len(d["runs"])):
        f = out / f"obs_r{i}.json"
        obs[i] = json.loads(f.read_text()) if f.exists() else None
    logs = {i: (out / f"log_r{i}.txt").read_text()[-1500:] for i in range(len(d["runs"]))
            if (out / f"log_r{i}.txt").exists()}
    res = {"scenario": d["id"], "backend": backend, "t0": t0,
           "materialize": info, "events": events, "obs": obs, "log_tail": logs,
           "spec": d}
    (out / "result.json").write_text(json.dumps(res, indent=1, ensure_ascii=False))
    return res


# --------------------------------------------------------------------------- модель и оракул

VARIANT = {"fastrtps": "fnmatch/enclave", "cyclonedds": "fnmatch/enclave", "zenoh": "segment/profile"}
_BACKEND = {"b": "fastrtps"}


def _allowed(d, policy_id, node_id, op, topic, kind="topics"):
    """Решение модели в варианте, который соответствует способу перевода политики:
    DDS: права анклава (объединение профилей), шаблоны fnmatch; Zenoh: права профиля узла."""
    if policy_id is None:
        return False
    sc = base_scenario(d, policy_id)
    by = dict(M.decide_node(sc, node_id, kind, op, topic).by_variant)
    return by[VARIANT[_BACKEND["b"]]] == M.ALLOW


def judge(res: dict) -> dict:
    d = res["spec"]
    t0 = res["t0"]
    _BACKEND["b"] = res["backend"]
    ks = {k["id"]: k for k in d["keystores"]}
    nodes = {n["id"]: n for n in d["nodes"]}
    runs = d["runs"]
    started = {e["run"]: e["t"] for e in res["events"] if e["event"] == "start"}

    def current(t):
        cur = None
        for k in sorted(d["keystores"], key=lambda k: k["at"]):
            if k["at"] <= t:
                cur = k
        return cur

    def valid(kid, t):
        if kid is None:
            return False
        vf = ks[kid].get("valid_for")
        return vf is None or t < vf

    # наблюдения: (отправитель-запуск, получатель-запуск, тема) -> множество корзин
    seen = defaultdict(set)
    for i, ob in (res["obs"] or {}).items():
        i = int(i)
        if not ob:
            continue
        for m in ob["received"]:
            parts = m["data"].split("|")
            if len(parts) < 4:
                continue
            p_run = int(parts[3][1:])
            seen[(p_run, i, m["topic"])].add(int((m["tw"] - t0) // BIN))
    flows = []
    for pi, P in enumerate(runs):
        for si, Sr in enumerate(runs):
            if pi == si or pi not in started or si not in started:
                continue
            pn, sn = nodes[P["node"]], nodes[Sr["node"]]
            pairs = [(t, "topics", "publish", "subscribe") for t in set(pn.get("pub", [])) & set(sn.get("sub", []))]
            pairs += [(t, "services", "reply", "request") for t in set(pn.get("srv", [])) & set(sn.get("cli", []))]
            for topic, kind, op_p, op_s in pairs:
                lo = max(started[pi], started[si])
                hi = min(P["stop"], Sr["stop"])
                if hi - lo < BIN:
                    continue
                pk, sk = P.get("keystore"), Sr.get("keystore")
                hs = lo
                load_ok = (_allowed(d, ks[pk]["policy"] if pk else None, pn["id"], op_p, topic, kind) and
                           _allowed(d, ks[sk]["policy"] if sk else None, sn["id"], op_s, topic, kind) and
                           valid(pk, hs) and valid(sk, hs))
                cls = defaultdict(int)
                for b in range(int(lo // BIN), int(hi // BIN)):
                    t = (b + 0.5) * BIN
                    if t - lo < TRANSIENT:
                        continue
                    cur = current(t)
                    sec_ok = bool(cur and _allowed(d, cur["policy"], pn["id"], op_p, topic, kind) and
                                  _allowed(d, cur["policy"], sn["id"], op_s, topic, kind) and
                                  valid(pk, t) and valid(sk, t))
                    obs = b in seen.get((pi, si, topic), ())
                    if obs and sec_ok:
                        c = "ok"
                    elif obs and load_ok:
                        if not (valid(pk, t) and valid(sk, t)):
                            c = "EXPIRY_LAG"
                        elif started[pi] >= (cur or {}).get("at", 0) and pk != (cur or {}).get("id") or \
                                started[si] >= (cur or {}).get("at", 0) and sk != (cur or {}).get("id"):
                            c = "STALE_ACCEPT"
                        else:
                            c = "REVOKE_LAG"
                    elif obs:
                        if pk is None or sk is None:
                            c = "UNAUTH"
                        elif not (valid(pk, hs) and valid(sk, hs)):
                            c = "EXPIRED_ACCEPT"
                        else:
                            c = "EXCESS"
                    elif load_ok and sec_ok:
                        c = "MISSING"
                    elif load_ok:
                        c = "strict_ok"
                    else:
                        c = "ok"
                    cls[c] += 1
                flows.append({"pub_run": pi, "sub_run": si, "pub": pn["id"], "sub": sn["id"],
                              "topic": topic, "kind": kind, "pub_keystore": pk, "sub_keystore": sk,
                              "handshake": round(hs, 2), "load_ok": load_ok, "bins": dict(cls)})
    summary = defaultdict(int)
    for f in flows:
        for c, n in f["bins"].items():
            if c not in ("ok",):
                summary[c] += n
    start_fail = [i for i in range(len(runs)) if i in started and not (res["obs"] or {}).get(str(i), (res["obs"] or {}).get(i))]
    return {"scenario": res["scenario"], "backend": res["backend"], "role": d.get("role"),
            "classes": dict(summary), "flows": flows, "runs_without_observations": start_fail}


def main(argv=None) -> int:
    argv = argv or sys.argv[1:]
    if argv[0] == "run":
        d = load(argv[1])
        out = Path(argv[3])
        res = run(d, argv[2], out)
        (out / "judge.json").write_text(json.dumps(judge(res), indent=1))
    elif argv[0] == "judge":
        out = Path(argv[1])
        res = json.loads((out / "result.json").read_text())
        j = judge(res)
        (out / "judge.json").write_text(json.dumps(j, indent=1))
        print(json.dumps(j["classes"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
