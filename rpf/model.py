"""Эталонная модель политики SROS 2 для одиночных событий.

Модель отвечает на вопрос «должна ли пройти операция» на уровне понятий ROS 2:
узел N (в пространстве имён NS, запущенный с анклавом E) публикует в тему T
или подписывается на неё.

Правила модели и их источники (см. docs/MODEL.ru.md):

M1. Права принадлежат анклаву: все профили анклава объединяются
    (sros2, permissions.xsl: один grant на анклав со всеми профилями).
M2. Имя в правиле разрешается как имя ROS 2: "~" и "~/x" от полного имени
    узла профиля, относительное от ns профиля, абсолютное как есть.
M3. Запрет сильнее разрешения: если подходит хотя бы одно правило DENY,
    операция запрещена (permissions.xsl выводит deny_rule раньше allow_rule,
    DDS-Security 9.4.1.3: решает первое подходящее правило).
M4. Если не подошло ни одно правило, операция запрещена (<default>DENY</default>).
M5. Сообщение доставляется, если отправителю разрешена публикация,
    а получателю подписка на эту тему.

Неоднозначность N2: чьи это права. sros2 для DDS объединяет профили анклава
в один grant (M1), а zenoh_security_tools выпускает конфигурацию на каждый
профиль отдельно. Если узел делит анклав с другими профилями, модель считает
и вариант «права только своего профиля» и при расхождении возвращает AMBIG.

Неоднозначность N1: смысл шаблонов в именах. Схема политики допускает
выражения (тип Expression). В DDS тема сопоставляется как fnmatch без
FNM_PATHNAME ("*" совпадает и с "/"), в Zenoh "*" это ровно один сегмент,
"**" любое число сегментов. Модель считает оба варианта и, если они
расходятся, возвращает AMBIG.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass

from .scenario import Profile, Scenario

ALLOW, DENY, AMBIG = "ALLOW", "DENY", "AMBIG"
WILDCARDS = set("*?[")
MATCH_VARIANTS = ("fnmatch", "segment")
SCOPES = ("enclave", "profile")
VARIANTS = tuple(f"{m}/{sc}" for sc in SCOPES for m in MATCH_VARIANTS)


def fqn(ns: str, name: str) -> str:
    ns = "/" + ns.strip("/") if ns.strip("/") else ""
    return f"{ns}/{name}"


def resolve(name: str, ns: str, node: str) -> str:
    """Разрешение имени по правилам ROS 2 (без переназначений)."""
    if name == "~":
        return fqn(ns, node)
    if name.startswith("~/"):
        return fqn(ns, node) + "/" + name[2:]
    if name.startswith("/"):
        return name
    base = "/" + ns.strip("/") if ns.strip("/") else ""
    return f"{base}/{name}"


def has_wildcard(s: str) -> bool:
    return any(c in WILDCARDS for c in s)


def _segment_match(pattern: str, name: str) -> bool:
    """Сопоставление в стиле ключевых выражений Zenoh: * = один сегмент, ** = любое число."""
    p = [c for c in pattern.strip("/").split("/")]
    n = [c for c in name.strip("/").split("/")]

    def rec(i: int, j: int) -> bool:
        if i == len(p):
            return j == len(n)
        if p[i] == "**":
            return any(rec(i + 1, k) for k in range(j, len(n) + 1))
        if j == len(n):
            return False
        if p[i] == "*":
            return n[j] != "" and rec(i + 1, j + 1)
        return p[i] == n[j] and rec(i + 1, j + 1)

    return rec(0, 0)


def matches(pattern: str, name: str, variant: str) -> bool:
    if not has_wildcard(pattern):
        return pattern == name
    if variant == "fnmatch":
        return fnmatch.fnmatchcase(name, pattern)
    if variant == "segment":
        return _segment_match(pattern, name)
    raise ValueError(variant)


@dataclass(frozen=True)
class Decision:
    verdict: str                 # ALLOW | DENY | AMBIG
    by_variant: tuple            # ((variant, ALLOW|DENY), ...)
    reason: str


def _rules_for(profiles: list[Profile], kind: str, op: str):
    for p in profiles:
        for r in p.all_rules():
            if r.kind == kind and op in r.ops:
                for raw in r.names:
                    yield r.q, resolve(raw, p.ns, p.node), raw, p


def decide(sc: Scenario, enclave: str, kind: str, op: str, name: str,
           node: tuple[str, str] | None = None) -> Decision:
    """Решение для операции. node=(ns, name) включает вариант N2 «только свой профиль»."""
    all_profiles = sc.enclave(enclave).profiles
    res = []
    reasons = []
    for v in VARIANTS:
        mv, scope = v.split("/")
        if scope == "profile" and node is not None:
            profiles = [p for p in all_profiles
                        if fqn(p.ns, p.node) == fqn(node[0], node[1])]
        else:
            profiles = all_profiles
        deny = [raw for q, pat, raw, _ in _rules_for(profiles, kind, op)
                if q == "DENY" and matches(pat, name, mv)]
        allow = [raw for q, pat, raw, _ in _rules_for(profiles, kind, op)
                 if q == "ALLOW" and matches(pat, name, mv)]
        if deny:
            res.append((v, DENY))
            reasons.append(f"{v}: DENY по {deny[0]} (M3)")
        elif allow:
            res.append((v, ALLOW))
            reasons.append(f"{v}: ALLOW по {allow[0]}")
        else:
            res.append((v, DENY))
            reasons.append(f"{v}: нет правила (M4)")
    verdicts = {r for _, r in res}
    verdict = verdicts.pop() if len(verdicts) == 1 else AMBIG
    return Decision(verdict, tuple(res), "; ".join(reasons))


def decide_node(sc: Scenario, node_id: str, kind: str, op: str, name: str) -> Decision:
    n = next(x for x in sc.nodes if x.id == node_id)
    return decide(sc, n.enclave, kind, op, name, node=(n.ns, n.name))


def node_topic(sc: Scenario, node_id: str, topic: str) -> str:
    n = next(x for x in sc.nodes if x.id == node_id)
    return resolve(topic, n.ns, n.name)


def expected_delivery(sc: Scenario, sender_id: str, receiver_id: str, topic: str) -> Decision:
    """M5: доставка = публикация разрешена отправителю и подписка получателю."""
    s = next(x for x in sc.nodes if x.id == sender_id)
    r = next(x for x in sc.nodes if x.id == receiver_id)
    dp = decide_node(sc, sender_id, "topics", "publish", topic)
    ds = decide_node(sc, receiver_id, "topics", "subscribe", topic)
    by = []
    for (v, a), (_, b) in zip(dp.by_variant, ds.by_variant):
        by.append((v, ALLOW if a == ALLOW and b == ALLOW else DENY))
    verdicts = {x for _, x in by}
    verdict = verdicts.pop() if len(verdicts) == 1 else AMBIG
    return Decision(verdict, tuple(by), f"pub[{dp.reason}] sub[{ds.reason}]")


def candidate_flows(sc: Scenario):
    """Все тройки (отправитель, получатель, тема), где у отправителя есть публикация,
    а у получателя подписка на ту же разрешённую тему."""
    for s in sc.nodes:
        for tp in s.pub:
            t = node_topic(sc, s.id, tp)
            for r in sc.nodes:
                if r.id == s.id:
                    continue
                for ts in r.sub:
                    if node_topic(sc, r.id, ts) == t:
                        yield s.id, r.id, t
