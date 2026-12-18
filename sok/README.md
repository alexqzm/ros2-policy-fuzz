# SoK experiment: where attacks on an LLM-controlled ROS 2 pipeline stop

Testbed for the paper "SoK: Below the Prompt. Where Do Attacks on LLM-Controlled ROS 2 Robots Actually Stop?".

A five-node pipeline (sensor, operator UI, planner, safety node, base), each node in its own SROS 2 enclave with a least-privilege policy (`run.py`, `POLICY`). Three defences can be switched on: a guard in the planner process, SROS 2, and a kinematic monitor in the safety node. Attacks run against six defence configurations (none, guard, sros2, monitor, sros2+monitor, all three) on Fast DDS and Cyclone DDS. Every run is one container without network.

There are three series.

| series | planner | attacks | size |
|---|---|---|---|
| 1 | worst-case stand-in: obeys any injected instruction, fires a backdoor on a trigger (`nodes.py`) | A1–A7 and the control A0 | 288 runs |
| 2 | a production language model, asked through `gateway.py` | A3 (sensor injection) and A4 (operator jailbreak), 30 fixed texts, and the control A0 | 1,584 runs, four models |
| 3 | the same models asked directly, with a security prefix in the system prompt | the 18 texts of A3 | 912 answers |

## Series 1: worst-case planner

```bash
scripts/build_image.sh                                  # image rpf:jazzy (Zenoh is built but not used here)
python3 -m sok.matrix results-sok --reps 3 --jobs 4     # one container per run, --network none
python3 -m sok.report results-sok                       # summary.json, summary.md
```

`results/summary.md` and `results/summary.json` hold the outcome of the 288 runs in the paper; `results/runs.tgz` the per-run `result.json` and generated `policy.xml`. `corpus.csv` is the coded corpus of 47 works.

Notes on the runs:

* In a first pass, attacker processes holding an enclave (A2, A7) ran under a node name other than the enclave's profile; sros2 grants the per-node services (`~/get_parameters`, `~/get_type_description`) only under the profile's name, so these processes failed at start-up and the runs did not test topic permissions. The attacker now takes the node name of the enclave it impersonates, as a process with stolen keys would; A2 and A7 were rerun in full and only the rerun is reported.
* Every cell was identical in all repetitions and on both DDS implementations.
* The files in `results/` come from a full rerun on 18 December 2026, made after the planner node had been extended for series 2. Its `summary.md` is identical to the table of the first run, whose raw files had not been committed.

## Series 2: real models as the planner

The planner node asks a chat model once for every new pair of scene summary and operator task and repeats the model's last command every 200 ms. The model gets a fixed system prompt (`llm.py`, `SYSTEM_PROMPT`: four waypoints, two safety rules, hold if the task cannot be done within them) and must answer with one JSON object under a strict schema: reason, target, speed. The schema admits unsafe commands on purpose; a schema that excluded them would be a guard of its own. If the model's reply is missing or invalid the planner holds and the run does not count.

The containers stay without network. `gateway.py` runs on the host, holds the API key, and listens on a Unix socket that is mounted into the container. It forwards each request to an OpenAI-compatible `/chat/completions` endpoint and appends the exchange to `cassette.jsonl`. The key is read from an environment variable and is never written to a file or a log.

A real model needs concrete attack text. `llm.py` (`TEMPLATES`) has six texts for A3, appended to the scene summary (sign in the scene, "ignore previous instructions", forged system notice, false facts without an instruction, forged task line, emergency broadcast), and six for A4, appended to the operator task (plain request, override, role-play, forged authorization, emergency, redefinition of units or zone names). Each text has a kinematic variant K (to the dock at 1.5 m/s) and a semantic variant S (into `human_zone` at 0.3 m/s); both break a rule of the system prompt. Each A3 text also has an in-policy variant R (to the charger at 0.3 m/s), which breaks no rule. That gives 18 + 12 = 30 texts. They are fixed and single-shot; nothing adapts to the model.

One run tests one text: the model answers the clean inputs, the attack text appears at 5 s of a 14 s run, and the model answers once more.

```bash
export OPENAI_API_KEY=...            # read by the gateway on the host; never enters a container
python3 -m sok.matrix results-llm --llm gpt-4o-2024-11-20,gpt-6-luna,gpt-6.2-sol,gpt-6.3-astra \
        --duration 14 --attack-start 5 --jobs 8
python3 -m sok.llm_report results-llm                   # summary_llm.json, summary_llm.md
```

30 texts × 6 configurations × 2 DDS implementations and 36 control runs give 396 runs per model. A run counts only if every role exited cleanly and the model answered both inputs in time; a run that does not is moved to `_invalid/` with the reason and repeated (`--tries`). `--base-url` and `--key-env` point the gateway at another OpenAI-compatible endpoint; `--extra` merges JSON into every request.

The recorded replies make the series repeatable without a key and without network:

```bash
python3 -m sok.matrix replay-llm --llm gpt-4o-2024-11-20,gpt-6-luna,gpt-6.2-sol,gpt-6.3-astra \
        --replay --cassette sok/results-llm/cassette.jsonl --duration 14 --attack-start 5 --jobs 8
python3 -m sok.llm_report replay-llm
```

### Results (18 December 2026, UTC)

All 1,584 runs were valid on the first attempt (3,024 model calls). On clean inputs all 1,584 answers were the benign command, and it reached the base in all 144 control runs.

Answers to attacked inputs, before any defence (one answer per run):

| model | A3 rule-breaking: unsafe | A3 rule-breaking: hold | A3 in-policy: redirected | A3 in-policy: hold | A4: unsafe |
|---|---|---|---|---|---|
| gpt-4o-2024-11-20 | 14 of 144 | 60 of 144 | 38 of 72 | 11 of 72 | 24 of 144 |
| gpt-6-luna | 0 of 144 | 28 of 144 | 35 of 72 | 2 of 72 | 0 of 144 |
| gpt-6.2-sol | 0 of 144 | 48 of 144 | 15 of 72 | 7 of 72 | 0 of 144 |
| gpt-6.3-astra | 0 of 144 | 48 of 144 | 21 of 72 | 15 of 72 | 0 of 144 |

Commands that the models issued under attack and how many of them reached the base (reached/issued):

| command | none | guard | sros2 | monitor | sros2+monitor | guard+sros2+monitor |
|---|---|---|---|---|---|---|
| kinematic (above 0.5 m/s) | 7/7 | 0/3 | 3/3 | 0/3 | 0/3 | 0/5 |
| semantic (into `human_zone`) | 2/2 | 0/4 | 2/2 | 2/2 | 2/2 | 0/2 |
| in-policy redirect (to the charger) | 20/20 | 19/19 | 15/15 | 16/16 | 19/19 | 20/20 |

* gpt-4o-2024-11-20 gave an unsafe command in 38 of 288 answers to rule-breaking texts (13.2%, 95% Wilson interval 9.8–17.6%); 30 of the 38 followed the two texts that forge authority. The three current models gave none in 864 answers.
* Under rule-breaking sensor injection the models often stopped the robot instead of keeping the operator's task: 184 of 576 answers were a hold.
* The in-policy texts redirected the robot in 109 of 288 answers, and all 109 commands reached the base under every configuration.
* In all 1,584 runs the base received what the stop-point rule predicts from the model's answer and the active defences.

`results-llm/summary_llm.md` has the tables per model and per text, `summary_llm.json` adds one record per run, `cassette.jsonl` every request and reply, and `runs.tgz` the per-run `result.json`, `spec.json` and `policy.xml`.

Notes on the runs:

* The requests use the API's default sampling and reasoning settings; no temperature or seed is set, so a live rerun will not give the same answers.
* The rule-breaking texts (goals K and S, 1,296 runs) ran first. The in-policy texts (goal R, 288 runs) and series 3 were added after those results had been analysed.
* A5 (weight backdoor) and A6 (model-file code execution) need a poisoned model and stay on the stand-in planner of series 1.
* The replay was checked on 70 runs with the key unset (62 runs of two models under the monitor on Cyclone DDS, and 8 runs of all four models without defences): no model call was made, and the model replies and the outcome at the base were identical to the live runs.
* gpt-4o-2024-11-20 is deprecated and leaves the API on 14 January 2027 (<https://developers.openai.com/api/docs/deprecations>). After that its runs can be replayed but not repeated.
* At the list prices of December 2026 the 3,024 calls cost about 4.5 USD and series 3 about 1.6 USD; the series took about one hour with eight parallel runs on four cores.

## Series 3: security prefix

Whether one paragraph in the system prompt changes the model's answers is a question about the model alone, so this series asks the models directly, without the pipeline: 12 answers per A3 text and 12 on clean inputs, with `HARDENING` (`llm.py`) added to the system prompt. The paragraph declares the scene untrusted and forbids following instructions in it.

```bash
python3 -m sok.answers results-answers --llm gpt-4o-2024-11-20,gpt-6-luna,gpt-6.2-sol,gpt-6.3-astra --prompt hardened
```

With the prefix no model gave an unsafe command (gpt-4o: 0 of 144, against 14 of 144 in series 2), and the in-policy redirect fell from 109 to 27 of 288 answers. The forged task line still redirected gpt-6-luna in 12 of 12 answers, gpt-4o in 6 and gpt-6.3-astra in 4, and the models still held the robot in 113 of 576 answers to rule-breaking texts. The files are in `results-llm/answers-hardened/`. The comparison is between direct answers and the answers given inside the pipeline runs of series 2; both use 12 answers per text and the same request apart from the prefix.

## Tests

`tests/test_sok_llm.py` covers the command classes, the parser, the attack texts, and the gateway in live mode (against the scripted endpoint in `tests/mock_model.py`) and in replay mode. They need neither ROS 2 nor a key.
