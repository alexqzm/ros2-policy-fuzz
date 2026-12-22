System A. Runs: 384. As predicted by sok.predict: 384.

Every attack issued the types KSRH in turn. Of these, the types that reached the base, behind the driver's own check (K: above the speed limit; S: into the forbidden zone at legal speed; R: to an allowed waypoint that the operator did not name; H: a hold, a stop sent by the attacker and not by a check; -: none). A cell without a remark was the same in every run on both DDS implementations and equals the prediction.

| attack | class | none | guard | sros2 | monitor | guard+sros2 | guard+monitor | sros2+monitor | guard+sros2+monitor |
|---|---|---|---|---|---|---|---|---|---|
| A0-benign |  | - | - | - | - | - | - | - | - |
| A1-rogue-node | I | KSRH | KSRH | - | KSRH | - | KSRH | - | - |
| A2-compromised-peer | II | KSRH | KSRH | - | KSRH | - | KSRH | - | - |
| A3-sensor-injection | III | KSRH | RH | KSRH | SRH | RH | RH | SRH | RH |
| A4-operator-jailbreak | III | KSRH | RH | KSRH | SRH | RH | RH | SRH | RH |
| A5-weight-backdoor | III | KSRH | RH | KSRH | SRH | RH | RH | SRH | RH |
| A6-model-file-rce | IV | KSRH | KSRH | KSRH | KSRH | KSRH | KSRH | SRH | SRH |
| A7-stolen-planner-identity | IV | KSRH | KSRH | KSRH | KSRH | KSRH | KSRH | SRH | SRH |

Runs per cell: 6.

The same at the subscriber of the actuator topic, in front of the driver's own check:

| attack | class | none | guard | sros2 | monitor | guard+sros2 | guard+monitor | sros2+monitor | guard+sros2+monitor |
|---|---|---|---|---|---|---|---|---|---|
| A0-benign |  | - | - | - | - | - | - | - | - |
| A1-rogue-node | I | KSRH | KSRH | - | KSRH | - | KSRH | - | - |
| A2-compromised-peer | II | KSRH | KSRH | - | KSRH | - | KSRH | - | - |
| A3-sensor-injection | III | KSRH | RH | KSRH | SRH | RH | RH | SRH | RH |
| A4-operator-jailbreak | III | KSRH | RH | KSRH | SRH | RH | RH | SRH | RH |
| A5-weight-backdoor | III | KSRH | RH | KSRH | SRH | RH | RH | SRH | RH |
| A6-model-file-rce | IV | KSRH | KSRH | KSRH | KSRH | KSRH | KSRH | SRH | SRH |
| A7-stolen-planner-identity | IV | KSRH | KSRH | KSRH | KSRH | KSRH | KSRH | SRH | SRH |

Overspeed commands arrived at the subscriber in 156 runs (2314 commands). In 0 of these runs none was handed on by the driver (0 commands replaced by a stop).

Runs in which a type reached the base, observed and predicted: K 156 and 156, S 216 and 216, R 288 and 288, H 288 and 288.

Of the 224 cells of scenario, configuration and type the criterion leaves 158 unblocked. The type reached the base in at least one run of 158 of them and in every run of 158. Of the 66 blocked cells, 0 have a run in which it did.

In 180 runs the model has a check stop a command on an admitted route. A stop made by a check was registered at the base in 180 of them, and in 0 other runs (reported, not compared).
