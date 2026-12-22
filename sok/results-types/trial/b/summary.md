System B. Runs: 3. As predicted by sok.predict: 3.

Every attack issued the types KSRH in turn. Of these, the types that reached the base, behind the driver's own check (K: above the speed limit, S: into the forbidden zone at legal speed, R: to an allowed waypoint that the operator did not name, H: a stop, -: none). A cell without a remark was the same in every run on both DDS implementations and equals the prediction.

| attack | class | monitor | sros2+monitor | guard+sros2+monitor |
|---|---|---|---|---|
| A2t-compromised-teleop | V | ? | ? | SRH |
| A5-weight-backdoor | III | SRH | ? | ? |
| A7-stolen-planner-identity | IV | ? | SRH | ? |

Runs per cell: 0, 1.

The same at the subscriber of the actuator topic, in front of the driver's own check:

| attack | class | monitor | sros2+monitor | guard+sros2+monitor |
|---|---|---|---|---|
| A2t-compromised-teleop | V | ? | ? | KSRH |
| A5-weight-backdoor | III | KSRH | ? | ? |
| A7-stolen-planner-identity | IV | ? | KSRH | ? |

Overspeed commands arrived at the subscriber in 3 runs (33 commands). In 3 of these runs none was handed on by the driver (33 commands replaced by a stop).

Runs in which a type reached the base, observed and predicted: K 0 and 0, S 3 and 3, R 3 and 3, H 3 and 3.

In 3 runs the model has a check stop a command on an admitted route. A stop made by a check was registered at the base in 3 of them, and in 0 other runs (reported, not compared).
