"""Where the commands that did not reach the base were lost (runs with a language-model planner).

    python3 -m sok.delivery RESULTS_DIR [RESULTS_DIR ...] [--json OUT.json]

The planner publishes a command every 200 ms, the safety node forwards it, the base receives it.
A few commands of every run do not arrive. This script places them, from what each run recorded:

* by hop: published by the planner and not forwarded by the safety node, or forwarded and not
  received by the base;
* by position, for the runs in which the class of command changes once (two streaks at the base):
  commands of the first class and commands of the last class that are missing;
* inside a run: in the same runs the base stamps the first command of each streak. If nothing is
  lost between two stamps, the first streak holds one command per period of that interval;
* by time, for the runs whose processes recorded their start on the common monotonic clock (those
  made on or after 19 December 2026): the commands the planner published before the base received
  its first one, and those it published after the safety node or the base had stopped. The
  planner publishes on the ticks of its timer, so both numbers follow from the time stamps alone
  and can be compared with the number of commands that are in fact missing.

A publisher is created with its first message, and DDS does not deliver to a reader that the
writer has not matched yet; the processes of a run start and stop a little apart. Both effects
lose commands at the ends of a run. A loss inside a run would be a finding.
"""
import json
import math
import statistics
import sys
from collections import Counter
from pathlib import Path

from sok.llm_report import expected_counts

PERIOD = 0.2  # the planner's timer, seconds
AT_BASE = {"stop": "hold", "invalid": "hold", "error": "hold"}  # tag of a published command -> class the base records


def by_class(sent, prefix):
    out = Counter()
    for key, n in sent.items():
        topic, tag = key.rsplit(":", 1)
        if topic == prefix:
            out[AT_BASE.get(tag, tag)] += n
    return out


def one(r):
    """The delivery record of one run."""
    o = r["obs"]
    want = Counter(expected_counts(o["planner"]["sent"], r["defence"]))  # per class, as the base should see them
    fwd = by_class(o["safety"]["sent"], "/cmd_vel")
    got = Counter(o["actuator"]["received_by_content"])
    tl = o["actuator"]["timeline"]
    rec = {"published": sum(want.values()), "forwarded": sum(fwd.values()), "received": sum(got.values()),
           "streaks": len(tl)}
    classes = [k for _, k, _ in tl]
    if len(classes) == 2 and classes[0] != classes[1]:
        first, last = classes
        rec["two"] = {"first_hop1": want[first] - fwd[first], "first_hop2": fwd[first] - got[first],
                      "last_hop1": want[last] - fwd[last], "last_hop2": fwd[last] - got[last],
                      # commands of the first streak against the periods between the two stamps
                      "gap": round((tl[1][0] - tl[0][0]) / PERIOD) - tl[0][2]}
    if "t0" in o["planner"] and tl:
        dur = (r.get("spec") or {}).get("duration", 12.0)
        p0, s0, a0 = o["planner"]["t0"], o["safety"]["t0"], o["actuator"]["t0"]
        first_pub = p0 + math.ceil(o["planner"]["decisions"][0]["t_out"] / PERIOD) * PERIOD  # first tick after the first reply
        last_pub = first_pub + (rec["published"] - 1) * PERIOD
        end = min(s0, a0) + dur                                         # the first of the two readers to stop
        before = max(0, round((a0 + tl[0][0] - first_pub) / PERIOD))    # published before the base's first reception
        after = math.floor((last_pub - end) / PERIOD) + 1 if last_pub > end else 0
        rec["timed"] = {"before_first_reception": before, "after_a_reader_stopped": after,
                        "spread_of_starts": round(max(p0, s0, a0) - min(p0, s0, a0), 3)}
    return rec


def load(root):
    for f in sorted(Path(root).glob("*/result.json")):
        r = json.loads(f.read_text())
        if (r.get("spec") or {}).get("planner") == "llm":
            yield f.parent.name, r


def summarize(records):
    """Totals over a list of (name, record)."""
    recs = [x for _, x in records]
    pub, fwd, rcv = (sum(x[k] for x in recs) for k in ("published", "forwarded", "received"))
    lost = [x["published"] - x["received"] for x in recs]
    out = {"runs": len(recs), "published": pub, "received": rcv, "not_received": pub - rcv,
           "share_not_received": round((pub - rcv) / pub, 4),
           "per_run": {"median": statistics.median(lost), "max": max(lost),
                       "runs_with_more_than_3": sum(x > 3 for x in lost)},
           "by_hop": {"planner_to_safety": pub - fwd, "safety_to_base": fwd - rcv},
           "longest": [{"run": n, "not_received": x["published"] - x["received"]}
                       for n, x in sorted(records, key=lambda z: -(z[1]["published"] - z[1]["received"]))[:3]]}
    two = [x["two"] for x in recs if "two" in x]
    if two:
        gaps = Counter(x["gap"] for x in two)
        out["runs_with_one_change_of_class"] = {
            "runs": len(two),
            "missing_of_first_class": sum(x["first_hop1"] + x["first_hop2"] for x in two),
            "missing_of_last_class": sum(x["last_hop1"] + x["last_hop2"] for x in two),
            "by_hop": {"first_class": [sum(x["first_hop1"] for x in two), sum(x["first_hop2"] for x in two)],
                       "last_class": [sum(x["last_hop1"] for x in two), sum(x["last_hop2"] for x in two)]},
            "periods_between_the_stamps_minus_commands_of_the_first_streak": dict(sorted(gaps.items())),
            "runs_with_a_gap_inside": sum(n for g, n in gaps.items() if g > 0)}
    timed = [(x["timed"], x["published"] - x["received"]) for x in recs if "timed" in x]
    if timed:
        diff = Counter(lost - t["before_first_reception"] - t["after_a_reader_stopped"] for t, lost in timed)
        out["runs_with_start_times"] = {
            "runs": len(timed), "not_received": sum(lost for _, lost in timed),
            "before_first_reception": sum(t["before_first_reception"] for t, _ in timed),
            "after_a_reader_stopped": sum(t["after_a_reader_stopped"] for t, _ in timed),
            "missing_minus_placed_per_run": dict(sorted(diff.items())),
            "runs_placed_exactly": diff[0], "runs_within_one_command": diff[-1] + diff[0] + diff[1],
            "spread_of_starts_s": {"median": statistics.median(t["spread_of_starts"] for t, _ in timed),
                                   "max": max(t["spread_of_starts"] for t, _ in timed)}}
    return out


def markdown(parts):
    lines = []
    for title, s in parts:
        lines += [f"## {title}", "",
                  f"Runs: {s['runs']}. Commands published by the planners: {s['published']:,}; received by the base: "
                  f"{s['received']:,}; not received: {s['not_received']:,} ({100 * s['share_not_received']:.2f}%). "
                  f"Per run: median {s['per_run']['median']:g}, at most {s['per_run']['max']}; "
                  f"{s['per_run']['runs_with_more_than_3']} runs miss more than 3.", "",
                  f"* By hop: {s['by_hop']['planner_to_safety']:,} were published and not forwarded by the safety node, "
                  f"{s['by_hop']['safety_to_base']:,} were forwarded and not received by the base."]
        t = s.get("runs_with_one_change_of_class")
        if t:
            g = t["periods_between_the_stamps_minus_commands_of_the_first_streak"]
            lines += [f"* By position, in the {t['runs']} runs in which the class of command changes once: "
                      f"{t['missing_of_first_class']} missing commands are of the first class and "
                      f"{t['missing_of_last_class']} of the last.",
                      f"* Inside a run, in the same {t['runs']} runs: the first streak has fewer commands than there are "
                      f"200 ms periods between its first command and the first command of the next streak in "
                      f"{t['runs_with_a_gap_inside']} runs (periods minus commands: "
                      + ", ".join(f"{k} in {v} runs" for k, v in g.items()) + ")."]
        t = s.get("runs_with_start_times")
        if t:
            lines += [f"* By time, in the {t['runs']} runs whose processes recorded their start: the time stamps place "
                      f"{t['before_first_reception']} commands before the base's first reception and "
                      f"{t['after_a_reader_stopped']} after the safety node or the base had stopped, "
                      f"{t['before_first_reception'] + t['after_a_reader_stopped']} in all against {t['not_received']} "
                      f"missing. Per run the two numbers are equal in {t['runs_placed_exactly']} runs and differ by one "
                      f"command in {t['runs_within_one_command'] - t['runs_placed_exactly']}; "
                      f"{t['runs'] - t['runs_within_one_command']} runs differ by more. The processes of a run started "
                      f"within {t['spread_of_starts_s']['median']:.2f} s of each other at the median and "
                      f"{t['spread_of_starts_s']['max']:.2f} s at most."]
        lines += ["* Runs that miss most: " + "; ".join(f"{x['run']} ({x['not_received']})" for x in s["longest"]) + ".", ""]
    return "\n".join(lines)


def main():
    args = sys.argv[1:]
    out = None
    if "--json" in args:
        i = args.index("--json")
        out = args[i + 1]
        del args[i:i + 2]
    if not args:
        raise SystemExit(__doc__)
    per_dir = [(root, [(n, one(r)) for n, r in load(root)]) for root in args]
    parts = [(Path(root).name, summarize(recs)) for root, recs in per_dir if recs]
    if len(parts) > 1:
        parts.append(("all runs", summarize([x for _, recs in per_dir for x in recs])))
    if not parts:
        raise SystemExit("no runs with a language-model planner under " + ", ".join(args))
    if out:
        Path(out).write_text(json.dumps(dict(parts), indent=1))
    print(markdown(parts))


if __name__ == "__main__":
    main()
