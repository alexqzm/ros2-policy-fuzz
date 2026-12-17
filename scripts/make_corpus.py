"""Генерирует ручной корпус этапа 1 (corpus/*.json).

Сценарии, которые воспроизводят ещё не раскрытые находки, хранятся отдельно
(corpus_private/, не в репозитории) и появятся после исправления.

Раскладка по умолчанию: один анклав /demo, в нём профиль на каждый узел,
все узлы запускаются с этим анклавом. Так устроены политики, которые
строит `ros2 security generate_policy`. Отдельные сценарии проверяют
раскладку «анклав на узел» из учебника sros2.
"""
import json
import sys
from pathlib import Path

out = Path(sys.argv[1] if len(sys.argv) > 1 else "corpus")
out.mkdir(exist_ok=True)


def rule(ops, q, *names, kind="topics"):
    return {"kind": kind, "ops": ops if isinstance(ops, list) else [ops], "q": q, "names": list(names)}


def prof(node, rules, ns="/"):
    return {"ns": ns, "node": node, "rules": rules}


def node(i, name=None, ns="/", pub=(), sub=(), enclave="/demo", zc="policy"):
    return {"id": i, "name": name or i, "ns": ns, "pub": list(pub), "sub": list(sub),
            "enclave": enclave, "zenoh_config": zc}


def sc(id, title, hyp, profiles, nodes, note="", enclaves=None):
    d = {"id": id, "title": title, "hypothesis": hyp, "note": note,
         "enclaves": enclaves or [{"path": "/demo", "profiles": profiles}], "nodes": nodes}
    (out / f"{id}.json").write_text(json.dumps(d, indent=1, ensure_ascii=False) + "\n")


L = prof("listener", [rule("subscribe", "ALLOW", "/chatter")])

sc("c01-baseline", "Разрешённая публикация и подписка", "",
   [prof("talker", [rule("publish", "ALLOW", "/chatter")]), L],
   [node("talker", pub=["/chatter"]), node("listener", sub=["/chatter"])])

sc("c02-default-deny", "Нет правила подписки: запрет по умолчанию", "",
   [prof("talker", [rule("publish", "ALLOW", "/chatter")]),
    prof("listener", [rule("subscribe", "ALLOW", "/other")])],
   [node("talker", pub=["/chatter"]), node("listener", sub=["/chatter"])])

sc("c05-star-nested", "Звёздочка и вложенное имя", "H1",
   [prof("talker", [rule("publish", "ALLOW", "/robot/*")]),
    prof("listener", [rule("subscribe", "ALLOW", "/robot/arm/cmd", "/robot/speed")])],
   [node("talker", pub=["/robot/arm/cmd", "/robot/speed"]),
    node("listener", sub=["/robot/arm/cmd", "/robot/speed"])])

sc("c06-doublestar", "Двойная звёздочка", "H1",
   [prof("talker", [rule("publish", "ALLOW", "/robot/**")]),
    prof("listener", [rule("subscribe", "ALLOW", "/robot/arm/cmd", "/robot/speed")])],
   [node("talker", pub=["/robot/arm/cmd", "/robot/speed"]),
    node("listener", sub=["/robot/arm/cmd", "/robot/speed"])])

sc("c07-question-mark", "Знак вопроса в шаблоне", "H1",
   [prof("talker", [rule("publish", "ALLOW", "/cmd?")]),
    prof("listener", [rule("subscribe", "ALLOW", "/cmd1")])],
   [node("talker", pub=["/cmd1"]), node("listener", sub=["/cmd1"])])

sc("c12-dual-attribute", "Один элемент с publish и subscribe", "O3",
   [prof("talker", [rule(["publish", "subscribe"], "ALLOW", "/chatter")]),
    prof("listener", [rule(["publish", "subscribe"], "ALLOW", "/chatter")])],
   [node("talker", pub=["/chatter"]), node("listener", sub=["/chatter"])],
   note="Метаморфная пара к c01: смысл тот же, запись другая.")

sc("c13-enclave-per-node", "Анклав на каждый узел (раскладка учебника sros2)", "",
   None,
   [node("talker", pub=["/chatter"], enclave="/demo/talker"),
    node("listener", sub=["/chatter"], enclave="/demo/listener")],
   enclaves=[{"path": "/demo/talker", "profiles": [prof("talker", [rule("publish", "ALLOW", "/chatter")])]},
             {"path": "/demo/listener", "profiles": [L]}])

sc("c15-intruder-policy-config", "Узел делит анклав с другими профилями", "N2",
   [prof("talker", [rule("publish", "ALLOW", "/chatter")]), L,
    prof("intruder", [rule("subscribe", "ALLOW", "/other")])],
   [node("talker", pub=["/chatter"]), node("listener", sub=["/chatter"]),
    node("intruder", pub=["/chatter"])],
   note="Узел intruder в том же анклаве /demo, что и talker. По M1 права анклава "
        "объединяются (DDS), а по профилю (Zenoh) публикации в /chatter у него нет.")
print("ok", len(list(out.glob('*.json'))))
