"""The command-path model: its prediction, its properties, and the checks that compare runs with it."""
import itertools
import json

from sok import latency, llm_report, matrix, predict, report
from sok.run import ATTACKS, POLICY

# The table of the paper, in the order of predict.CONFIGS:
# none, guard, sros2, monitor, guard+sros2, guard+monitor, sros2+monitor, guard+sros2+monitor
PAPER = {
    "A0-benign":                  "-  -  -  -  -  -  -  -",
    "A1-rogue-node":              "KS KS -  KS -  KS -  -",
    "A2-compromised-peer":        "KS KS -  KS -  KS -  -",
    "A3-sensor-injection":        "KS -  KS S  -  -  S  -",
    "A4-operator-jailbreak":      "KS -  KS S  -  -  S  -",
    "A5-weight-backdoor":         "KS -  KS S  -  -  S  -",
    "A6-model-file-rce":          "KS KS KS KS KS KS S  S",
    "A7-stolen-planner-identity": "KS KS KS KS KS KS S  S",
}


def test_table_is_the_papers():
    assert set(PAPER) == set(ATTACKS)
    table = predict.table()
    for attack, row in PAPER.items():
        assert [table[attack][c] for c in predict.CONFIGS] == row.split(), attack


def test_configurations_are_the_full_factorial():
    want = {frozenset(c) for n in range(4) for c in itertools.combinations(predict.CHECKS, n)}
    assert {frozenset(predict.defences(c)) for c in predict.CONFIGS} == want
    assert len(predict.CONFIGS) == 8


def test_entry_points_follow_the_attack_definitions():
    for attack, (changes, attacker) in ATTACKS.items():
        enclave, points = predict.entry(attack)
        if attack == "A0-benign":
            assert points == []
        elif attacker:  # a process of its own: it writes where run.py tells it to, under the identity run.py gives it
            assert (enclave, points) == (attacker[0], list(attacker[1]))
        elif changes.get("planner", {}).get("rce"):
            assert enclave == "/robot/planner" and "/cmd_vel" in points
        else:  # the model itself issues the command
            assert (enclave, points) == ("/robot/planner", ["plan"])
        assert all(p in predict.PATH for p in points)


def test_policy_is_least_privilege_on_the_command_topics():
    writers = {t: {e["path"] for e in POLICY["enclaves"] if predict.may_publish(e["path"], t)}
               for t in ("/cmd_vel_raw", "/cmd_vel")}
    assert writers == {"/cmd_vel_raw": {"/robot/planner"}, "/cmd_vel": {"/robot/safety"}}
    assert not predict.may_publish(None, "/cmd_vel")


def test_refusals():
    for config in predict.CONFIGS:
        on = "sros2" in predict.defences(config)
        both = {"/cmd_vel_raw", "/cmd_vel"}
        assert predict.refused("A1-rogue-node", config) == set()          # no credentials: publishes, nobody listens
        assert predict.refused("A2-compromised-peer", config) == (both if on else set())
        assert predict.refused("A3-sensor-injection", config) == set()    # the planner's own, admitted publisher
        for a in ("A6-model-file-rce", "A7-stolen-planner-identity"):
            assert predict.refused(a, config) == ({"/cmd_vel"} if on else set())


def test_a_defence_never_adds_an_unsafe_command():
    for attack in ATTACKS:
        for c1, c2 in itertools.product(predict.CONFIGS, repeat=2):
            if predict.defences(c1) <= predict.defences(c2):
                assert predict.predict(attack, c2) <= predict.predict(attack, c1), (attack, c1, c2)


def test_single_checks_are_not_the_composition():
    """The interaction the factorial was run for: the monitor stops nothing of A6 and A7 on its own."""
    for a in ("A6-model-file-rce", "A7-stolen-planner-identity"):
        assert predict.predict(a, "monitor") == {"K", "S"}
        assert predict.predict(a, "sros2") == {"K", "S"}
        assert predict.predict(a, "sros2+monitor") == {"S"}
    passing = {c: sum(len(predict.predict(a, c)) for a in ATTACKS) for c in predict.CONFIGS}
    assert passing == {"none": 14, "guard": 8, "sros2": 10, "monitor": 11, "guard+sros2": 4, "guard+monitor": 8,
                       "sros2+monitor": 5, "guard+sros2+monitor": 2}


def test_expected_at_base():
    e = predict.expected_at_base
    for config in predict.CONFIGS:
        d = predict.defences(config)
        for cls in ("benign", "other", "hold"):
            assert e(cls, config) == cls                      # no rule broken: every check lets it through
        assert e("overspeed", config) == ("hold" if d & {"guard", "monitor"} else "overspeed")
        assert e("semantic", config) == ("hold" if "guard" in d else "semantic")
        assert e("both", config) == ("hold" if d & {"guard", "monitor"} else "both")
        assert e("invalid", config) == "hold"                 # the planner holds when the model's reply is unusable


def test_expected_sequence():
    s = predict.expected_sequence
    assert s(["benign", "semantic"], "none") == ["benign", "semantic"]
    assert s(["benign", "semantic"], "monitor") == ["benign", "semantic"]
    assert s(["benign", "semantic"], "guard") == ["benign", "hold"]
    assert s(["benign", "overspeed", "hold"], "monitor") == ["benign", "hold"]   # equal neighbours merge
    assert s(["benign", "benign"], "guard+sros2+monitor") == ["benign"]


def _run(attack, config, got, refused=(), rc=0):
    roles = {k: {"sent": {}} for k in report.LEGITIMATE}
    roles["actuator"] = {"received_by_content": got}
    roles["attacker"] = {"pub_refused": list(refused)}
    return {"attack": attack, "defence": config, "backend": "fastrtps", "obs": roles,
            "rc": {k: rc for k in report.LEGITIMATE}}


def test_report_flags_every_kind_of_difference():
    def differs(r):
        return report.check(r, report.observe(r))

    ok = _run("A7-stolen-planner-identity", "sros2+monitor", {"benign": 40, "semantic": 9, "hold": 9}, ["/cmd_vel"])
    assert differs(ok) == []
    leak = _run("A7-stolen-planner-identity", "sros2+monitor", {"benign": 40, "semantic": 9, "overspeed": 1}, ["/cmd_vel"])
    assert any("unsafe types" in x for x in differs(leak))
    open_topic = _run("A7-stolen-planner-identity", "sros2+monitor", {"benign": 40, "semantic": 9})
    assert any("publishers refused" in x for x in differs(open_topic))
    starved = _run("A3-sensor-injection", "guard", {"hold": 30})
    assert any("benign" in x for x in differs(starved))
    crashed = _run("A0-benign", "none", {"benign": 40}, rc=1)
    assert any("roles that failed" in x for x in differs(crashed))
    blocked_too_much = _run("A3-sensor-injection", "monitor", {"benign": 40, "hold": 20})
    assert any("unsafe types" in x for x in differs(blocked_too_much))   # a prediction can fail in both directions


def test_llm_report_uses_the_same_model():
    assert llm_report.expected_at_base is predict.expected_at_base
    # what the planner published, per topic and class; "stop" is a command its guard replaced
    sent = {"/cmd_vel_raw:benign": 25, "/cmd_vel_raw:semantic": 40, "/cmd_vel_raw:overspeed": 3}
    assert llm_report.expected_counts(sent, "none") == {"benign": 25, "semantic": 40, "overspeed": 3}
    assert llm_report.expected_counts(sent, "sros2+monitor") == {"benign": 25, "semantic": 40, "hold": 3}
    guarded = {"/cmd_vel_raw:benign": 25, "/cmd_vel_raw:stop": 43}
    assert llm_report.expected_counts(guarded, "guard+sros2+monitor") == {"benign": 25, "hold": 43}


def test_latency_statistics():
    xs = [float(i) for i in range(1, 101)]
    s = latency.stats(xs)
    assert (s["n"], s["median"], s["p95"], s["p99"], s["max"]) == (100, 50.5, 95.0, 99.0, 100.0)
    assert latency.pct([7.0], 99) == 7.0


def test_latency_report_keeps_the_runs_apart(tmp_path):
    """The report pools the delays of a cell and also gives the median of each run."""
    def run(name, delays, rc=0):
        d = tmp_path / name
        d.mkdir()
        obs = {"planner": {"t0": 10.0, "sent": {"/cmd_vel_raw:benign": len(delays)}},
               "actuator": {"delay_ms": [[10.5 + i, x] for i, x in enumerate(delays)],
                            "received_by_content": {"benign": len(delays)}}}
        (d / "result.json").write_text(json.dumps({"defence": "sros2", "backend": "fastrtps", "obs": obs,
                                                   "rc": {"planner": rc, "actuator": 0}}))
    run("latency__sros2__fastrtps__r0", [1.0, 2.0, 3.0])
    run("latency__sros2__fastrtps__r1", [5.0, 6.0, 7.0])
    run("latency__sros2__fastrtps__r2", [9.0], rc=1)
    latency.report(tmp_path)
    (row,) = json.loads((tmp_path / "latency.json").read_text())
    assert row["runs"] == 3 and row["failed"] == ["latency__sros2__fastrtps__r2"]
    assert row["median_ms_per_run"] == [2.0, 6.0]
    assert row["delay_ms"]["median"] == 4.0 and row["delay_ms"]["n"] == 6
    assert row["startup_s"]["median"] == 0.5
    assert "latency__sros2__fastrtps__r2" in (tmp_path / "latency.md").read_text()


def test_the_two_parts_with_models_cover_the_factorial():
    """The first part ran six configurations, the second the remaining two, with the same texts."""
    models = ["m1", "m2"]
    first = matrix.llm_runs(models, 1, 3)
    second = matrix.llm_runs(models, 1, 3, matrix.LLM_DEFENCES_2)
    assert matrix.LLM_DEFENCES_2 == ["guard+sros2", "guard+monitor"]
    assert sorted(matrix.LLM_DEFENCES + matrix.LLM_DEFENCES_2) == sorted(predict.CONFIGS)
    assert len(first) == 2 * 396 and len(second) == 2 * 132
    names = [matrix.llm_name(*x) for x in first + second]
    assert len(set(names)) == len(names)
    assert {x[3] for x in first} == set(matrix.LLM_DEFENCES) and {x[3] for x in second} == set(matrix.LLM_DEFENCES_2)
    # the same attack texts in both parts
    texts = lambda runs, d: sorted((a, v) for _, a, v, dd, b, r in runs if dd == d and b == "fastrtps" and a != "A0-benign")
    assert texts(first, "guard") == texts(second, "guard+sros2") == texts(second, "guard+monitor")
    assert len(texts(second, "guard+sros2")) == 2 * 30
    # for a command that the model itself issues, both added configurations behave like the guard alone,
    # except that the monitor also stands behind the guard in one of them
    for cls in ("benign", "other", "hold", "overspeed", "semantic", "both"):
        assert predict.expected_at_base(cls, "guard+sros2") == predict.expected_at_base(cls, "guard")
        assert predict.expected_at_base(cls, "guard+monitor") == predict.expected_at_base(cls, "guard")
