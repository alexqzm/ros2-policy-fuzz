"""Оракулы O1 (эталонная модель) и O2 (сравнение реализаций).

Наблюдение: тройка (отправитель, получатель, тема) доставлена, если получатель
записал хотя бы одно сообщение с меткой отправителя в этой теме.
"""

from __future__ import annotations

from . import model as M
from .scenario import Scenario

# Классы расхождений из README (раздел 7), которые различаются на этапе 1.
D1 = "D1"   # избыточный доступ
D2 = "D2"   # недостаточный доступ
D7 = "D7"   # обход точки проверки (узел без собственных ограничений)
OK = "OK"
AMB = "AMBIG"
NOOBS = "NOOBS"  # узел не дал наблюдения (упал, не стартовал)
NOCFG = "NOCFG"  # генератор Zenoh не выпустил конфигурацию для узла
L1 = "L1"        # локальная операция удалась, хотя модель её запрещает (только DDS)
L2 = "L2"        # локальная операция отклонена, хотя модель её разрешает (только DDS)


def observed_flows(sc: Scenario, result: dict) -> dict:
    """{(sender, receiver, topic): count} по наблюдениям."""
    by_fqn = {}
    for n in sc.nodes:
        by_fqn[M.fqn(n.ns, n.name)] = n.id
    flows: dict = {}
    for rid, o in result["obs"].items():
        if not o:
            continue
        for m in o["received"]:
            parts = m["data"].split("|")
            if len(parts) != 3:
                continue
            sender_fqn, topic, _ = parts
            sid = by_fqn.get(sender_fqn)
            key = (sid, rid, topic)
            flows[key] = flows.get(key, 0) + 1
    return flows


def judge(sc: Scenario, result: dict) -> list[dict]:
    """O1: сравнение каждой возможной доставки с моделью."""
    obs = observed_flows(sc, result)
    nodes = {n.id: n for n in sc.nodes}
    rows = []
    for s, r, t in M.candidate_flows(sc):
        exp = M.expected_delivery(sc, s, r, t)
        got = obs.get((s, r, t), 0) > 0
        no_obs = result["obs"].get(r) is None or result["obs"].get(s) is None
        skipped = any(result.get("nodes", {}).get(x, {}).get("skipped") for x in (s, r))
        attacker = result["backend"] == "zenoh" and nodes[s].zenoh_config == "unrestricted"
        if skipped:
            cls = D2 if exp.verdict == M.ALLOW else (NOCFG if exp.verdict == M.AMBIG else OK)
        elif no_obs:
            cls = NOOBS
        elif exp.verdict == M.AMBIG:
            cls = AMB
        elif got and exp.verdict == M.DENY:
            cls = D7 if attacker else D1
        elif not got and exp.verdict == M.ALLOW:
            cls = D2
        else:
            cls = OK
        rows.append({"sender": s, "receiver": r, "topic": t, "expected": exp.verdict,
                     "by_variant": dict(exp.by_variant), "delivered": got,
                     "count": obs.get((s, r, t), 0), "class": cls, "why": exp.reason})
    return rows


def judge_local(sc: Scenario, result: dict) -> list[dict]:
    """O1 для локальных операций (создание издателя и подписчика).

    DDS-Security требует локальной проверки (check_create_datawriter/datareader),
    поэтому сравнение делается только для DDS. В Zenoh ACL действует на уровне
    сообщений, и создание сущностей не отклоняется.
    """
    if result["backend"] not in ("fastrtps", "cyclonedds"):
        return []
    rows = []
    for n in sc.nodes:
        o = result["obs"].get(n.id)
        if not o:
            continue
        failed = {(e["op"], e["topic"]) for e in o.get("errors", [])}
        for op, topics in (("publish", n.pub), ("subscribe", n.sub)):
            for t in topics:
                name = M.node_topic(sc, n.id, t)
                exp = M.decide_node(sc, n.id, "topics", op, name)
                err = ("pub" if op == "publish" else "sub", t) in failed
                if exp.verdict == M.AMBIG:
                    cls = AMB
                elif err and exp.verdict == M.ALLOW:
                    cls = L2
                elif not err and exp.verdict == M.DENY:
                    cls = L1
                else:
                    cls = OK
                rows.append({"node": n.id, "op": op, "topic": name, "expected": exp.verdict,
                             "error": err, "class": cls})
    return rows


def differential(per_backend: dict[str, list[dict]]) -> list[dict]:
    """O2: тройки, на которых реализации дали разную доставку."""
    keys = {}
    for b, rows in per_backend.items():
        for row in rows:
            keys.setdefault((row["sender"], row["receiver"], row["topic"]), {})[b] = row["delivered"]
    out = []
    for k, v in sorted(keys.items()):
        if len(set(v.values())) > 1:
            out.append({"sender": k[0], "receiver": k[1], "topic": k[2], "delivered": v})
    return out
