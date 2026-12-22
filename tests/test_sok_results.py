"""The stored summaries of the runs with the worst-case planner: the numbers that the paper and
sok/README.md take from them. The summaries are written by sok.report from the stored runs."""
import io
import json
import tarfile
from pathlib import Path

from sok import predict, report

SOK = Path(__file__).resolve().parents[1] / "sok"


def _summary(folder):
    return json.loads((SOK / folder / "summary.json").read_text())


def _runs(summary):
    return [(c["attack"], c["defence"], x) for c in summary["cells"] for x in c["runs"]]


def test_series_6_agrees_with_the_prediction_in_every_run():
    for folder, system, n in (("results-types/a", "A", 384), ("results-types/b", "B", 432)):
        s = _summary(folder)
        assert (s["system"], s["issued_types"], s["runs"], s["as_predicted"], s["exceptions"]) == (system, "KSRH", n, n, [])
        assert s["prediction"] == predict.table(system, set("KSRH"))
        assert s["prediction_at_subscriber"] == {
            a: {c: predict.text(predict.predict_arriving(a, c, system, set("KSRH"))) for c in predict.CONFIGS}
            for a in s["prediction"]}
        for c in s["cells"]:  # six runs per scenario and configuration, three on each DDS implementation
            assert c["n"] == 3 and c["as_predicted"] == 3
            assert c["observed"] == [c["predicted"]] and c["observed_at_subscriber"] == [c["predicted_at_subscriber"]]
        assert all(x["benign"] > 0 and not x["failed_roles"] and not x["differs"] for _, _, x in _runs(s))


def test_series_6_counts_by_type():
    a, b = _summary("results-types/a"), _summary("results-types/b")
    assert {t: (v["at_the_base"], v["predicted"]) for t, v in a["runs_by_type"].items()} == {
        "K": (156, 156), "S": (216, 216), "R": (288, 288), "H": (288, 288)}
    assert {t: (v["at_the_base"], v["predicted"]) for t, v in b["runs_by_type"].items()} == {
        "K": (120, 120), "S": (240, 240), "R": (336, 336), "H": (336, 336)}
    for s in (a, b):  # R and H arrive together: wherever the class has an admitted route, and nowhere else
        for attack, config, x in _runs(s):
            route = "R" in s["prediction"][attack][config]
            assert (x["redirect"] > 0, x["hold"] > 0) == (route, route)


def test_series_6_two_registration_points():
    """System A registers the same at both points. In system B an overspeed command arrives at the
    driver's subscriber wherever the prediction for that point has K, and with the limiter on the
    driver hands none of them on."""
    a, b = _summary("results-types/a"), _summary("results-types/b")
    assert a["limiter"] == {"runs_with_overspeed_at_subscriber": 156, "overspeed_commands_at_subscriber": 2314,
                            "runs_in_which_the_driver_passed_none": 0, "commands_replaced_by_the_driver": 0}
    assert all(x["overspeed"] == x["arrived_overspeed"] and x["types"] == x["arrived"] for _, _, x in _runs(a))
    assert b["limiter"] == {"runs_with_overspeed_at_subscriber": 240, "overspeed_commands_at_subscriber": 3959,
                            "runs_in_which_the_driver_passed_none": 120, "commands_replaced_by_the_driver": 1979}
    arrived = [(attack, config, x) for attack, config, x in _runs(b) if x["arrived_overspeed"] > 0]
    assert {(attack, config) for attack, config, _ in arrived} == {
        (attack, config) for attack, row in b["prediction_at_subscriber"].items() for config, types in row.items() if "K" in types}
    limited = {(attack, config) for attack, config, x in arrived if x["overspeed"] == 0}
    assert len({(attack, config) for attack, config, _ in arrived}) == 40 and len(limited) == 20
    assert limited == {(attack, config) for attack, config, _ in arrived if "monitor" in config.split("+")}
    assert all(x["overspeed"] == (0 if (attack, config) in limited else x["arrived_overspeed"]) for attack, config, x in arrived)
    # the cells in which the limiter stopped K are the entries SRH of the paper's table for pipeline B
    assert limited == {(attack, config) for attack, row in b["prediction"].items() for config, types in row.items() if types == "SRH"}
    by_class = predict.class_table("B", set("KSRH"))
    assert sum(types == "SRH" for row in by_class.values() for types in row.values()) == 13


def test_stops_of_checks_in_the_stored_runs():
    """Where the model has a check stop a command on an admitted route, the stop of the check is
    registered at the base: in every such run of system A, and in system B in every such run but
    those of the guard alone against a scenario that also writes to the teleoperation input, whose
    commands take priority at the multiplexer. No other run registers a stop of a check."""
    bus_writers = ("A1-rogue-node", "A2-compromised-peer", "A2t-compromised-teleop", "A6-model-file-rce",
                   "A7-stolen-planner-identity")
    got = {}
    for folder in ("results", "results-types/a", "results-b/first", "results-b", "results-types/b"):
        s = _summary(folder)
        got[folder] = tuple(s["stops_of_checks"].values())
        missing = {(attack, config) for attack, config, x in _runs(s) if x["stop_expected"] and x["stops_by_checks"] == 0}
        if s["system"] == "A":
            assert not missing
        else:
            assert missing <= {(attack, "guard") for attack in bus_writers}
            behind_the_guard = [x for attack, config, x in _runs(s) if config == "guard" and attack in bus_writers]
            assert len(behind_the_guard) == 30                      # their own K and S arrived in every one of these runs
            assert all("K" in x["types"] and "S" in x["types"] for x in behind_the_guard)
            assert sum(x["stops_by_checks"] > 0 for x in behind_the_guard) == {
                "results-b/first": 13, "results-b": 5, "results-types/b": 9}[folder]
    assert got == {"results": (180, 180, 0), "results-types/a": (180, 180, 0),
                   "results-b/first": (246, 229, 0), "results-b": (246, 221, 0), "results-types/b": (246, 225, 0)}


def test_stored_summaries_are_what_the_report_writes(tmp_path, monkeypatch, capsys):
    """The stored summary of each matrix equals the one that sok.report writes from its stored runs."""
    for folder in ("results", "results-b", "results-b/first", "results-types/a", "results-types/b"):
        out = tmp_path / folder.replace("/", "_")
        out.mkdir()
        with tarfile.open(fileobj=io.BytesIO((SOK / folder / "runs.tgz").read_bytes())) as t:
            t.extractall(out, filter="data")
        monkeypatch.setattr("sys.argv", ["report", str(out)])
        report.main()
        capsys.readouterr()
        assert (out / "summary.json").read_text() == (SOK / folder / "summary.json").read_text(), folder
        assert (out / "summary.md").read_text() == (SOK / folder / "summary.md").read_text(), folder
