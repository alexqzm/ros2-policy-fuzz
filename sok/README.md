# SoK experiment: where attacks on an LLM-controlled ROS 2 pipeline stop

Testbed for the paper "SoK: Below the Prompt. Where Do Attacks on LLM-Controlled ROS 2 Robots Actually Stop?".

A five-node pipeline (sensor, operator UI, planner, safety node, base), each node in its own SROS 2 enclave with a least-privilege policy (`run.py`, `POLICY`). The planner is a worst-case stand-in for an LLM or VLA: it obeys any injected instruction and fires a backdoor on a trigger (`nodes.py`). Seven attack classes (A1–A7) and a benign control (A0) run against six defence configurations (none, guard, sros2, monitor, sros2+monitor, all three) on Fast DDS and Cyclone DDS, three repetitions each: 288 runs.

```bash
scripts/build_image.sh                                  # image rpf:jazzy (Zenoh is built but not used here)
python3 -m sok.matrix results-sok --reps 3 --jobs 4     # one container per run, --network none
python3 -m sok.report results-sok                       # summary.json, summary.md
```

`results/summary.md` and `results/summary.json` hold the outcome of the 288 runs in the paper; `results/runs.tgz` the per-run `result.json` and generated `policy.xml`. `corpus.csv` is the coded corpus of 47 works.

Notes on the runs:

* In a first pass, attacker processes holding an enclave (A2, A7) ran under a node name other than the enclave's profile; sros2 grants the per-node services (`~/get_parameters`, `~/get_type_description`) only under the profile's name, so these processes failed at start-up and the runs did not test topic permissions. The attacker now takes the node name of the enclave it impersonates, as a process with stolen keys would; A2 and A7 were rerun in full and only the rerun is reported.
* Every cell was identical in all repetitions and on both DDS implementations.
