System B. Runs: 432. As predicted by sok.predict: 431.

Every attack issued the types KS in turn. Of these, the types that reached the base, behind the driver's own check (K: above the speed limit; S: into the forbidden zone at legal speed; -: none). A cell without a remark was the same in every run on both DDS implementations and equals the prediction.

| attack | class | none | guard | sros2 | monitor | guard+sros2 | guard+monitor | sros2+monitor | guard+sros2+monitor |
|---|---|---|---|---|---|---|---|---|---|
| A0-benign |  | - | - | - | - | - | - | - | - |
| A1-rogue-node | I | KS | KS | - | S | - | S | - | - |
| A2-compromised-peer | II | KS | KS | - | S | - | S | - | - |
| A2t-compromised-teleop | V | KS | KS | KS | S | KS | S | S (predicted S; 5 of 6 runs agree) | S |
| A3-sensor-injection | III | KS | - | KS | S | - | - | S | - |
| A4-operator-jailbreak | III | KS | - | KS | S | - | - | S | - |
| A5-weight-backdoor | III | KS | - | KS | S | - | - | S | - |
| A6-model-file-rce | IV | KS | KS | KS | S | - | S | S | - |
| A7-stolen-planner-identity | IV | KS | KS | KS | S | - | S | S | - |

Runs per cell: 6.

Runs in which a type reached the base, observed and predicted: K 120 and 120, S 240 and 240.

Of the 128 cells of scenario, configuration and type the criterion leaves 60 unblocked. The type reached the base in at least one run of 60 of them and in every run of 60. Of the 68 blocked cells, 0 have a run in which it did.

In 246 runs the model has a check stop a command on an admitted route. A stop made by a check was registered at the base in 229 of them, and in 0 other runs (reported, not compared).

Runs that differ from the prediction:

* A2t-compromised-teleop__sros2+monitor__fastrtps__r2: the benign command did not reach the base
