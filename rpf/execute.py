"""Исполнение одного сценария на одном rmw (запускается внутри образа rpf:jazzy).

    python3 -m rpf.execute SCENARIO.json BACKEND OUTDIR

BACKEND: fastrtps | cyclonedds | zenoh.

Шаги:
1. политика -> policy.xml;
2. хранилище ключей и анклавы штатным `ros2 security` (create_keystore,
   generate_artifacts);
3. для zenoh конфигурации сессий штатным `zenoh_security_tools generate_configs`
   (только контроль доступа, без TLS, как в разделе «Try access control» его README);
4. одновременный запуск всех узлов-зондов с их анклавами, сбор наблюдений.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from . import scenario as S

RMW = {
    "fastrtps": "rmw_fastrtps_cpp",
    "cyclonedds": "rmw_cyclonedds_cpp",
    "zenoh": "rmw_zenoh_cpp",
}
DOMAIN_ID = 0  # контейнер изолирован (--network none); sros2 по умолчанию выпускает права для домена 0
PROBE_SECONDS = 8.0


def sh(cmd, cwd=None, env=None, check=True):
    p = subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def zenoh_share() -> Path:
    out = sh(["ros2", "pkg", "prefix", "rmw_zenoh_cpp"]).stdout.strip()
    return Path(out) / "share" / "rmw_zenoh_cpp" / "config"


def materialize(sc: S.Scenario, backend: str, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    (out / "policy.xml").write_text(S.policy_xml(sc))
    info: dict = {"artifacts": {}}
    ks = out / "keystore"
    if ks.exists():
        shutil.rmtree(ks)
    sh(["ros2", "security", "create_keystore", str(ks)])
    sh(["ros2", "security", "generate_artifacts", "-k", str(ks), "-p", str(out / "policy.xml")])
    for e in sc.enclaves:
        perm = ks / "enclaves" / e.path.strip("/") / "permissions.xml"
        info["artifacts"][e.path] = str(perm.relative_to(out)) if perm.exists() else None
    if backend == "zenoh":
        zdir = out / "zenoh"
        zdir.mkdir(exist_ok=True)
        cfg = zenoh_share()
        p = sh(["ros2", "run", "zenoh_security_tools", "generate_configs",
                "-p", str(out / "policy.xml"),
                "-d", str(DOMAIN_ID),
                "-c", str(cfg / "DEFAULT_RMW_ZENOH_SESSION_CONFIG.json5"),
                "-r", str(cfg / "DEFAULT_RMW_ZENOH_ROUTER_CONFIG.json5")],
               cwd=zdir, check=False)
        info["zenoh_generate"] = {"rc": p.returncode, "stdout": p.stdout[-2000:],
                                  "stderr": p.stderr[-2000:]}
        info["zenoh_configs"] = sorted(x.name for x in zdir.glob("*.json5"))
    return info


def node_env(base: dict, backend: str, out: Path, node: S.Node) -> dict:
    env = dict(base)
    env["RMW_IMPLEMENTATION"] = RMW[backend]
    env["ROS_DOMAIN_ID"] = str(DOMAIN_ID)
    env["ROS_AUTOMATIC_DISCOVERY_RANGE"] = "LOCALHOST"
    if backend in ("fastrtps", "cyclonedds"):
        env["ROS_SECURITY_KEYSTORE"] = str(out / "keystore")
        env["ROS_SECURITY_ENABLE"] = "true"
        env["ROS_SECURITY_STRATEGY"] = "Enforce"
    else:
        cfg = out / "zenoh" / f"{node.name}.json5"
        if node.zenoh_config == "unrestricted":
            env["ZENOH_SESSION_CONFIG_URI"] = str(
                zenoh_share() / "DEFAULT_RMW_ZENOH_SESSION_CONFIG.json5")
        elif cfg.exists():
            env["ZENOH_SESSION_CONFIG_URI"] = str(cfg)
        else:
            return None  # генератор не выпустил конфигурацию для узла: узел не запускается
    return env


def run(sc: S.Scenario, backend: str, out: Path) -> dict:
    info = materialize(sc, backend, out)
    base = dict(os.environ)
    repo = str(Path(__file__).resolve().parent.parent)
    base["PYTHONPATH"] = repo + os.pathsep + base.get("PYTHONPATH", "")
    procs = []
    router = None
    try:
        if backend == "zenoh":
            renv = dict(base)
            renv["RMW_IMPLEMENTATION"] = RMW[backend]
            # По умолчанию маршрутизатор слушает tcp/[::]:7447; в контейнере без IPv6
            # переносим его на 127.0.0.1. На контроль доступа это не влияет.
            renv["ZENOH_CONFIG_OVERRIDE"] = 'listen/endpoints=["tcp/127.0.0.1:7447"]'
            router = subprocess.Popen(["ros2", "run", "rmw_zenoh_cpp", "rmw_zenohd"], env=renv,
                                      stdout=open(out / "zenohd.log", "w"),
                                      stderr=subprocess.STDOUT, start_new_session=True)
            time.sleep(1.5)
        node_info = {}
        for n in sc.nodes:
            cfg = {"name": n.name, "namespace": n.ns, "pub": n.pub, "sub": n.sub,
                   "duration": PROBE_SECONDS, "period": 0.2}
            cpath = out / f"probe_{n.id}.json"
            cpath.write_text(json.dumps(cfg))
            env = node_env(base, backend, out, n)
            if env is None:
                node_info[n.id] = {"zenoh_config": None, "skipped": "no_config"}
                continue
            node_info[n.id] = {"zenoh_config": env.get("ZENOH_SESSION_CONFIG_URI")}
            cmd = [sys.executable, "-m", "rpf.probe", str(cpath), str(out / f"obs_{n.id}.json"),
                   "--ros-args", "--enclave", n.enclave]
            procs.append((n.id, subprocess.Popen(
                cmd, env=env, stdout=open(out / f"log_{n.id}.txt", "w"),
                stderr=subprocess.STDOUT, start_new_session=True)))
        rcs = {}
        for nid, p in procs:
            try:
                rcs[nid] = p.wait(timeout=PROBE_SECONDS + 25)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                rcs[nid] = "timeout"
    finally:
        for _, p in procs:
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGKILL)
        if router is not None:
            os.killpg(router.pid, signal.SIGINT)
            try:
                router.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(router.pid, signal.SIGKILL)

    obs = {}
    for n in sc.nodes:
        f = out / f"obs_{n.id}.json"
        obs[n.id] = json.loads(f.read_text()) if f.exists() else None
    log_tail = {n.id: (out / f"log_{n.id}.txt").read_text()[-1500:]
                for n in sc.nodes if (out / f"log_{n.id}.txt").exists()}
    return {"scenario": sc.id, "backend": backend, "rc": rcs, "materialize": info,
            "nodes": node_info, "obs": obs, "log_tail": log_tail}


def main() -> int:
    sc = S.load(sys.argv[1])
    backend = sys.argv[2]
    out = Path(sys.argv[3])
    res = run(sc, backend, out)
    (out / "result.json").write_text(json.dumps(res, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
