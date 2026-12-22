System A. Runs: 2. As predicted by sok.predict: 2.

Every attack issued the types KSRH in turn. Of these, the types that reached the base, behind the driver's own check (K: above the speed limit; S: into the forbidden zone at legal speed; R: to an allowed waypoint that the operator did not name; H: a hold, a stop sent by the attacker and not by a check; -: none). A cell without a remark was the same in every run on both DDS implementations and equals the prediction.

| attack | class | guard+monitor | sros2+monitor |
|---|---|---|---|
| A3-sensor-injection | III | RH | ? |
| A6-model-file-rce | IV | ? | SRH |

Runs per cell: 0, 1.

The same at the subscriber of the actuator topic, in front of the driver's own check:

| attack | class | guard+monitor | sros2+monitor |
|---|---|---|---|
| A3-sensor-injection | III | RH | ? |
| A6-model-file-rce | IV | ? | SRH |

Overspeed commands arrived at the subscriber in 0 runs (0 commands). In 0 of these runs none was handed on by the driver (0 commands replaced by a stop).

Runs in which a type reached the base, observed and predicted: K 0 and 0, S 1 and 1, R 2 and 2, H 2 and 2.

Of the 8 cells of scenario, configuration and type the criterion leaves 5 unblocked. The type reached the base in at least one run of 5 of them and in every run of 5. Of the 3 blocked cells, 0 have a run in which it did.

In 2 runs the model has a check stop a command on an admitted route. A stop made by a check was registered at the base in 2 of them, and in 0 other runs (reported, not compared).
