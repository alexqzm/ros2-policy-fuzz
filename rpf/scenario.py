"""Формат сценария и построение политики SROS 2.

Сценарий (JSON):

    {
      "id": "c01-baseline",
      "title": "...",
      "hypothesis": "",
      "enclaves": [
        {"path": "/demo/talker",
         "profiles": [
           {"ns": "/", "node": "talker",
            "rules": [
              {"kind": "topics", "ops": ["publish"], "q": "ALLOW", "names": ["chatter"]}
            ]}
         ]}
      ],
      "nodes": [
        {"id": "talker", "enclave": "/demo/talker", "name": "talker", "ns": "/",
         "pub": ["chatter"], "sub": [], "zenoh_config": "policy"}
      ]
    }

Правило с двумя операциями ("ops": ["publish", "subscribe"]) записывается
в политику одним элементом с двумя атрибутами, как в примерах sros2.
Поле "base": false у профиля отключает базовые правила узла
(rosout, parameter_events, сервисы параметров).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

OPS = {
    "topics": ("publish", "subscribe"),
    "services": ("reply", "request"),
}
ITEM = {"topics": "topic", "services": "service"}
QUALIFIERS = ("ALLOW", "DENY")

# Базовые права любого узла rclpy, разложенные по одному атрибуту на элемент,
# чтобы не зависеть от разбора элементов с двумя атрибутами (это отдельный сценарий).
BASE_RULES = [
    {"kind": "topics", "ops": ["publish"], "q": "ALLOW", "names": ["/rosout"]},
    {"kind": "topics", "ops": ["publish"], "q": "ALLOW", "names": ["/parameter_events"]},
    {"kind": "topics", "ops": ["subscribe"], "q": "ALLOW", "names": ["/parameter_events"]},
    {"kind": "topics", "ops": ["subscribe"], "q": "ALLOW", "names": ["/clock"]},
]
_PARAM_SERVICES = [
    "~/describe_parameters", "~/get_parameter_types", "~/get_parameters",
    "~/list_parameters", "~/set_parameters", "~/set_parameters_atomically",
    "~/get_type_description",
]
BASE_RULES += [
    {"kind": "services", "ops": ["reply"], "q": "ALLOW", "names": _PARAM_SERVICES},
    {"kind": "services", "ops": ["request"], "q": "ALLOW", "names": _PARAM_SERVICES},
]


@dataclass
class Rule:
    kind: str
    ops: list[str]
    q: str
    names: list[str]


@dataclass
class Profile:
    ns: str
    node: str
    rules: list[Rule]
    base: bool = True

    def all_rules(self) -> list[Rule]:
        extra = [Rule(**r) for r in BASE_RULES] if self.base else []
        return extra + self.rules


@dataclass
class Enclave:
    path: str
    profiles: list[Profile]


@dataclass
class Node:
    id: str
    enclave: str
    name: str
    ns: str = "/"
    pub: list[str] = field(default_factory=list)
    sub: list[str] = field(default_factory=list)
    srv: list[str] = field(default_factory=list)   # этап 2: сервисы, которые узел предоставляет
    cli: list[str] = field(default_factory=list)   # этап 2: сервисы, которые узел вызывает
    zenoh_config: str = "policy"  # policy | unrestricted


@dataclass
class Scenario:
    id: str
    title: str
    enclaves: list[Enclave]
    nodes: list[Node]
    hypothesis: str = ""
    note: str = ""
    backends: list[str] | None = None

    def enclave(self, path: str) -> Enclave:
        for e in self.enclaves:
            if e.path == path:
                return e
        raise KeyError(path)


def _check_rule(r: dict) -> Rule:
    rule = Rule(kind=r["kind"], ops=list(r["ops"]), q=r["q"], names=list(r["names"]))
    if rule.kind not in OPS:
        raise ValueError(f"неизвестный вид правила: {rule.kind}")
    if not rule.ops or any(op not in OPS[rule.kind] for op in rule.ops):
        raise ValueError(f"неверные операции {rule.ops} для {rule.kind}")
    if rule.q not in QUALIFIERS:
        raise ValueError(f"неверный квалификатор: {rule.q}")
    return rule


def from_dict(d: dict) -> Scenario:
    enclaves = [
        Enclave(
            path=e["path"],
            profiles=[
                Profile(ns=p["ns"], node=p["node"], base=p.get("base", True),
                        rules=[_check_rule(r) for r in p.get("rules", [])])
                for p in e["profiles"]
            ],
        )
        for e in d["enclaves"]
    ]
    nodes = [Node(**n) for n in d["nodes"]]
    sc = Scenario(id=d["id"], title=d["title"], enclaves=enclaves, nodes=nodes,
                  hypothesis=d.get("hypothesis", ""), note=d.get("note", ""),
                  backends=d.get("backends"))
    paths = {e.path for e in enclaves}
    for n in nodes:
        if n.enclave not in paths:
            raise ValueError(f"узел {n.id}: анклав {n.enclave} не описан в политике")
        if n.zenoh_config not in ("policy", "unrestricted"):
            raise ValueError(f"узел {n.id}: zenoh_config={n.zenoh_config}")
    if len({n.id for n in nodes}) != len(nodes):
        raise ValueError("повторяющиеся id узлов")
    return sc


def load(path: str | Path) -> Scenario:
    with open(path) as f:
        return from_dict(json.load(f))


def policy_xml(sc: Scenario) -> str:
    """Политика SROS 2 (формат 0.2.0) для сценария."""
    out = ['<?xml version="1.0" encoding="UTF-8"?>', '<policy version="0.2.0">', "  <enclaves>"]
    for e in sc.enclaves:
        out.append(f'    <enclave path="{escape(e.path)}">')
        out.append("      <profiles>")
        for p in e.profiles:
            out.append(f'        <profile ns="{escape(p.ns)}" node="{escape(p.node)}">')
            for r in p.all_rules():
                attrs = " ".join(f'{op}="{r.q}"' for op in r.ops)
                out.append(f"          <{r.kind} {attrs}>")
                for name in r.names:
                    out.append(f"            <{ITEM[r.kind]}>{escape(name)}</{ITEM[r.kind]}>")
                out.append(f"          </{r.kind}>")
            out.append("        </profile>")
        out.append("      </profiles>")
        out.append("    </enclave>")
    out += ["  </enclaves>", "</policy>", ""]
    return "\n".join(out)
