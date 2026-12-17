import glob
from pathlib import Path

import pytest

from rpf import model as M
from rpf import scenario as S

REPO = Path(__file__).resolve().parent.parent


def test_resolve():
    assert M.resolve("chatter", "/", "talker") == "/chatter"
    assert M.resolve("chatter", "/r1", "talker") == "/r1/chatter"
    assert M.resolve("~/status", "/r1", "talker") == "/r1/talker/status"
    assert M.resolve("~", "/", "talker") == "/talker"
    assert M.resolve("/abs", "/r1", "talker") == "/abs"


@pytest.mark.parametrize("pat,name,fn,seg", [
    ("/robot/*", "/robot/speed", True, True),
    ("/robot/*", "/robot/arm/cmd", True, False),
    ("/robot/**", "/robot/arm/cmd", True, True),
    ("/robot/**", "/robot", False, True),
    ("/cmd?", "/cmd1", True, False),
    ("/chatter", "/chatter", True, True),
])
def test_match_variants(pat, name, fn, seg):
    assert M.matches(pat, name, "fnmatch") is fn
    assert M.matches(pat, name, "segment") is seg


def _sc(talker_rules, listener_rules, pub=("/chatter",), sub=("/chatter",)):
    return S.from_dict({
        "id": "t", "title": "t",
        "enclaves": [{"path": "/demo", "profiles": [
            {"ns": "/", "node": "talker", "rules": talker_rules},
            {"ns": "/", "node": "listener", "rules": listener_rules}]}],
        "nodes": [
            {"id": "talker", "name": "talker", "enclave": "/demo", "pub": list(pub)},
            {"id": "listener", "name": "listener", "enclave": "/demo", "sub": list(sub)}]})


def test_deny_wins():
    sc = _sc([{"kind": "topics", "ops": ["publish"], "q": "ALLOW", "names": ["/chatter"]},
              {"kind": "topics", "ops": ["publish"], "q": "DENY", "names": ["/chatter"]}],
             [{"kind": "topics", "ops": ["subscribe"], "q": "ALLOW", "names": ["/chatter"]}])
    assert M.expected_delivery(sc, "talker", "listener", "/chatter").verdict == M.DENY


def test_enclave_union_vs_profile():
    sc = S.load(REPO / "corpus" / "c15-intruder-policy-config.json")
    d = M.decide_node(sc, "intruder", "topics", "publish", "/chatter")
    bv = dict(d.by_variant)
    assert bv["fnmatch/enclave"] == M.ALLOW and bv["fnmatch/profile"] == M.DENY
    assert d.verdict == M.AMBIG


def test_ambiguity_reported():
    sc = S.load(REPO / "corpus" / "c05-star-nested.json")
    d = M.expected_delivery(sc, "talker", "listener", "/robot/arm/cmd")
    assert d.verdict == M.AMBIG
    bv = dict(d.by_variant)
    assert bv["fnmatch/enclave"] == M.ALLOW and bv["segment/enclave"] == M.DENY


def test_policy_xml_dual_attribute():
    sc = S.load(REPO / "corpus" / "c12-dual-attribute.json")
    assert '<topics publish="ALLOW" subscribe="ALLOW">' in S.policy_xml(sc)


@pytest.mark.parametrize("path", sorted(glob.glob(str(REPO / "corpus" / "*.json"))))
def test_corpus_loads(path):
    sc = S.load(path)
    assert list(M.candidate_flows(sc))


def test_oracle_classes():
    from rpf import oracle as O
    sc = _sc([{"kind": "topics", "ops": ["publish"], "q": "ALLOW", "names": ["/robot/*"]},
              {"kind": "topics", "ops": ["publish"], "q": "DENY", "names": ["/robot/estop"]}],
             [{"kind": "topics", "ops": ["subscribe"], "q": "ALLOW",
               "names": ["/robot/estop", "/robot/speed"]}],
             pub=("/robot/estop", "/robot/speed"), sub=("/robot/estop", "/robot/speed"))
    res = {"backend": "zenoh", "obs": {
        "talker": {"received": []},
        "listener": {"received": [
            {"data": "/talker|/robot/estop|1"}, {"data": "/talker|/robot/speed|1"}]}}}
    rows = {r["topic"]: r["class"] for r in O.judge(sc, res)}
    assert rows == {"/robot/estop": O.D1, "/robot/speed": O.OK}
