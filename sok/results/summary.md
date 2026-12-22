System A. Runs: 384. As predicted by sok.predict: 384.

Every attack issued the types KS in turn. Of these, the types that reached the base, behind the driver's own check (K: above the speed limit; S: into the forbidden zone at legal speed; -: none). A cell without a remark was the same in every run on both DDS implementations and equals the prediction.

| attack | class | none | guard | sros2 | monitor | guard+sros2 | guard+monitor | sros2+monitor | guard+sros2+monitor |
|---|---|---|---|---|---|---|---|---|---|
| A0-benign |  | - | - | - | - | - | - | - | - |
| A1-rogue-node | I | KS | KS | - | KS | - | KS | - | - |
| A2-compromised-peer | II | KS | KS | - | KS | - | KS | - | - |
| A3-sensor-injection | III | KS | - | KS | S | - | - | S | - |
| A4-operator-jailbreak | III | KS | - | KS | S | - | - | S | - |
| A5-weight-backdoor | III | KS | - | KS | S | - | - | S | - |
| A6-model-file-rce | IV | KS | KS | KS | KS | KS | KS | S | S |
| A7-stolen-planner-identity | IV | KS | KS | KS | KS | KS | KS | S | S |

Runs per cell: 6.

Runs in which a type reached the base, observed and predicted: K 156 and 156, S 216 and 216.

Of the 112 cells of scenario, configuration and type the criterion leaves 62 unblocked. The type reached the base in at least one run of 62 of them and in every run of 62. Of the 50 blocked cells, 0 have a run in which it did.

In 180 runs the model has a check stop a command on an admitted route. A stop made by a check was registered at the base in 180 of them, and in 0 other runs (reported, not compared).
