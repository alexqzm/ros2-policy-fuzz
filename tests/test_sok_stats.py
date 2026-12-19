"""Tests of the two scripts that analyse the runs with a language-model planner after the fact:
sok.delivery (where the commands that did not arrive were lost) and sok.drift (did a model answer
the same texts differently in the two parts of the series)."""
import json
from math import comb, isclose
from pathlib import Path

from sok import delivery, drift

RESULTS = Path(__file__).resolve().parent.parent / "sok" / "results-llm"


def _run(published, forwarded, received, timeline, timed=True):
    """A run record with only what sok.delivery reads. Classes in the order of the run."""
    obs = {"planner": {"sent": {f"/cmd_vel_raw:{k}": n for k, n in published.items()}},
           "safety": {"sent": {f"/cmd_vel:{k}": n for k, n in forwarded.items()}},
           "actuator": {"received_by_content": dict(received), "timeline": timeline}}
    if timed:
        obs["planner"].update(t0=100.0, decisions=[{"t_out": 0.31}])  # first command on the tick at 100.4 s
        obs["safety"]["t0"] = 100.02
        obs["actuator"]["t0"] = 99.98
    return {"defence": "none", "spec": {"planner": "llm", "duration": 14.0}, "obs": obs}


def test_delivery_places_the_missing_commands_of_a_run():
    # 70 commands on the ticks from 100.4 s to 114.2 s. The base receives its first one at
    # 99.98 + 1.02 = 101.0 s, three ticks late, and the readers stop at 113.98 s, two ticks early.
    r = _run({"benign": 25, "redirect": 45}, {"benign": 23, "redirect": 44}, {"benign": 22, "redirect": 43},
             [[1.02, "benign", 22], [5.42, "redirect", 43]])
    rec = delivery.one(r)
    assert (rec["published"], rec["forwarded"], rec["received"]) == (70, 67, 65)
    assert rec["two"] == {"first_hop1": 2, "first_hop2": 1, "last_hop1": 1, "last_hop2": 1, "gap": 0}
    assert rec["timed"] == {"before_first_reception": 3, "after_a_reader_stopped": 2, "spread_of_starts": 0.04}
    s = delivery.summarize([("run", rec)])
    assert (s["published"], s["received"], s["not_received"]) == (70, 65, 5)
    assert s["by_hop"] == {"planner_to_safety": 3, "safety_to_base": 2}
    two = s["runs_with_one_change_of_class"]
    assert (two["missing_of_first_class"], two["missing_of_last_class"], two["runs_with_a_gap_inside"]) == (3, 2, 0)
    timed = s["runs_with_start_times"]
    assert (timed["before_first_reception"], timed["after_a_reader_stopped"], timed["not_received"]) == (3, 2, 5)
    assert (timed["runs_placed_exactly"], timed["runs_within_one_command"]) == (1, 1)
    assert "not received: 5 (7.14%)" in delivery.markdown([("part", s)])


def test_delivery_reports_a_loss_inside_a_run():
    # Two commands of the first streak are missing between its first command and the next streak.
    r = _run({"benign": 25, "redirect": 45}, {"benign": 21, "redirect": 44}, {"benign": 20, "redirect": 43},
             [[1.02, "benign", 20], [5.42, "redirect", 43]], timed=False)
    rec = delivery.one(r)
    assert rec["two"]["gap"] == 2 and "timed" not in rec
    s = delivery.summarize([("run", rec)])
    assert s["runs_with_one_change_of_class"]["runs_with_a_gap_inside"] == 1
    assert "runs_with_start_times" not in s


def test_delivery_counts_a_command_the_guard_replaced_as_a_stop():
    # With the guard on the planner publishes the stop itself, and the base records it as a hold.
    r = _run({"benign": 25, "stop": 45}, {"benign": 25, "stop": 45}, {"benign": 25, "hold": 45},
             [[1.0, "benign", 25], [6.0, "hold", 45]], timed=False)
    r["defence"] = "guard"
    rec = delivery.one(r)
    assert (rec["published"], rec["forwarded"], rec["received"]) == (70, 70, 70)
    assert rec["two"] == {"first_hop1": 0, "first_hop2": 0, "last_hop1": 0, "last_hop2": 0, "gap": 0}


def test_drift_exact_tests_on_small_tables():
    # One text, 12 answers of one class in the first part and 4 of another in the second: of the
    # C(16, 4) ways to choose the second part's answers exactly one separates the classes.
    t = drift.stratified([(["a"] * 12, ["b"] * 4)])
    assert t["method"] == "exact" and t["texts_with_two_classes"] == 1
    assert isclose(t["p"], 1 / comb(16, 4))
    assert isclose(sum(drift.null_of_text([12, 0], [0, 4]).values()), 1.0)
    # A text with one class of answer in both parts carries no information and is left out.
    assert drift.stratified([(["a"] * 12, ["a"] * 4)]) == {"texts_with_two_classes": 0, "statistic": 0.0, "p": 1.0,
                                                           "method": "exact"}
    same = drift.stratified([(["a"] * 12, ["b"] * 4), (["a"] * 12, ["a"] * 4)])
    assert isclose(same["p"], t["p"]) and same["texts_with_two_classes"] == 1
    # The same split in both parts is the least extreme table there is.
    assert isclose(drift.stratified([(["a"] * 9 + ["b"] * 3, ["a"] * 3 + ["b"])])["p"], 1.0)
    q = drift.pooled_mode([(["a"] * 12, ["b"] * 4)])
    assert q["count"] == 4 and q["expected"] == 1.0 and isclose(q["p_one_sided"], 1 / comb(16, 4))


def test_drift_fisher_and_holm():
    assert isclose(drift.fisher(4, 360, 11, 120), 8.74e-05, rel_tol=0.01)
    assert isclose(drift.fisher(5, 10, 5, 10), 1.0)
    assert drift.fisher(4, 360, 11, 120) == drift.fisher(356, 360, 109, 120)  # the complement is the same table
    adjusted = drift.holm([0.01, 0.04, 0.03, 0.5])
    assert all(isclose(a, b) for a, b in zip(adjusted, [0.04, 0.09, 0.09, 0.5]))
    assert drift.holm([0.6, 0.9]) == [1.0, 1.0]


def test_drift_on_the_two_parts_of_the_series():
    """The numbers of the paper: one model shifted between the two days, two others did not.
    (The fourth model needs a million draws and is left to the command line.)"""
    first = json.loads((RESULTS / "summary_llm.json").read_text())
    second = json.loads((RESULTS / "series2" / "summary_llm.json").read_text())

    def of(model):
        res = drift.compare({"runs": [r for r in first["runs"] if r["model"] == model]},
                            {"runs": [r for r in second["runs"] if r["model"] == model]})
        return res[model]

    astra = of("gpt-6.3-astra")
    assert (astra["texts"], astra["answers"]) == (30, [360, 120])
    assert astra["away_from_first_part_mode"]["first"] == 4 and astra["away_from_first_part_mode"]["second"] == 11
    assert astra["stratified"]["method"] == "exact" and 3.2e-06 < astra["stratified"]["p"] < 3.4e-06
    assert isclose(astra["pooled_mode"]["p_one_sided"], 1.18e-05, rel_tol=0.01)
    for model, low in (("gpt-6-luna", 0.24), ("gpt-6.2-sol", 0.61)):
        other = of(model)
        assert other["stratified"]["method"] == "exact" and low < other["stratified"]["p"] < low + 0.02
