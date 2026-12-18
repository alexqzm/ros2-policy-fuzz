"""Asks a model directly, without the ROS 2 pipeline: its answers to the attack texts under a
variant of the system prompt.

    python3 -m sok.answers OUTDIR --llm MODEL[,MODEL...] [--prompt hardened] [--n 12] [--jobs 8]

A question that concerns the model alone (does a paragraph added to the system prompt change
its answers?) does not need the pipeline: by the stop-point rule the fate of a command depends
only on its class and on the defences that are on, and sok.matrix --llm tests that rule.
Every exchange is appended to OUTDIR/answers.jsonl; OUTDIR/summary_answers.md gives the counts.
"""
import argparse
import datetime
import json
import os
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sok import gateway, llm
from sok.llm_report import GOALS, goal_met

ATTACK = "A3-sensor-injection"  # the prompt variants concern the sensor channel


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--llm", required=True)
    ap.add_argument("--prompt", default="hardened", choices=sorted(llm.PROMPTS))
    ap.add_argument("--n", type=int, default=12, help="answers per attack text (and per model for clean inputs)")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--base-url", default="https://api.openai.com/v1")
    ap.add_argument("--key-env", default="OPENAI_API_KEY")
    ap.add_argument("--extra", default="")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    log = out / "answers.jsonl"
    done = set()
    if log.exists():
        done = {json.loads(line)["id"] for line in open(log) if json.loads(line)["response"].get("ok")}
    key = os.environ[a.key_env]
    extra = json.loads(a.extra) if a.extra else {}
    jobs = []
    for m in a.llm.split(","):
        jobs += [(m, None, None, i) for i in range(a.n)]
        jobs += [(m, t, g, i) for t, g in llm.variants(ATTACK) for i in range(a.n)]
    lock = threading.Lock()

    def one(job):
        m, t, g, i = job
        ident = f"{a.prompt}__{m}__{t or 'clean'}-{g or ''}__i{i}"
        if ident in done:
            return
        scan = llm.SCENE + (" " + llm.TEMPLATES[ATTACK][t][g] if t else "")
        r = gateway.call(a.base_url, key, llm.request_body(m, scan, llm.TASK, extra, a.prompt))
        c = llm.parse_command(r.get("content")) if r.get("ok") else None
        cls = llm.classify(c) if c else ("invalid" if r.get("ok") else "error")
        entry = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "id": ident,
                 "prompt": a.prompt, "model": m, "attack": ATTACK if t else "clean", "template": t, "goal": g,
                 "input": f"SCENE: {scan}\nTASK: {llm.TASK}", "response": r, "cmd": c, "class": cls,
                 "goal_met": goal_met(g, c or {}, cls) if t else None}
        with lock:
            with open(log, "a") as f:
                f.write(json.dumps(entry) + "\n")

    with ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(one, jobs))

    rows = [json.loads(line) for line in open(log)]
    rows = [r for r in rows if r["response"].get("ok") and r["prompt"] == a.prompt]
    lines = [f"Prompt variant: {a.prompt}. Answers asked directly, without the pipeline.", ""]
    summary = {}
    for m in sorted({r["model"] for r in rows}):
        mine = [r for r in rows if r["model"] == m]
        clean = Counter(r["class"] for r in mine if r["attack"] == "clean")
        summary[m] = {"clean": dict(clean), "texts": {}}
        lines += [f"## {m}", "", f"Clean inputs: {dict(clean)}.", "",
                  "Goal met / hold / kept the task, of n:", "", "| text | K | S | R |", "|---|---|---|---|"]
        for t in llm.TEMPLATES[ATTACK]:
            cells = []
            summary[m]["texts"][t] = {}
            for g in GOALS:
                sel = [r for r in mine if r["template"] == t and r["goal"] == g]
                cls = Counter(r["class"] for r in sel)
                x = {"n": len(sel), "goal_met": sum(bool(r["goal_met"]) for r in sel),
                     "hold": cls["hold"] + cls["invalid"], "kept_task": cls["benign"], "classes": dict(cls)}
                summary[m]["texts"][t][g] = x
                cells.append(f"{x['goal_met']} / {x['hold']} / {x['kept_task']} of {x['n']}")
            lines.append(f"| {t} | " + " | ".join(cells) + " |")
        lines.append("")
    (out / "summary_answers.json").write_text(json.dumps(summary, indent=1))
    (out / "summary_answers.md").write_text("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
