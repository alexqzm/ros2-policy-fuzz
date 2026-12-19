Delay of a command from the planner's publish call to the base's callback, in ms, and start-up time (seconds from the planner's start to the first command that reached the base).

| configuration | DDS | runs | commands | median | p95 | p99 | max | start-up, median (min-max) |
|---|---|---|---|---|---|---|---|---|
| none | fastrtps | 5 | 4969 | 1.19 | 1.74 | 2.75 | 122.4 | 0.12 (0.04-0.24) |
| none | cyclonedds | 5 | 4988 | 1.10 | 1.55 | 2.48 | 13.5 | 0.02 (0.02-0.06) |
| guard | fastrtps | 5 | 4979 | 1.22 | 1.76 | 3.22 | 153.6 | 0.06 (0.02-0.20) |
| guard | cyclonedds | 5 | 4996 | 1.16 | 1.64 | 2.64 | 122.2 | 0.02 (0.02-0.04) |
| sros2 | fastrtps | 5 | 4893 | 1.66 | 2.30 | 3.08 | 47.3 | 0.42 (0.40-0.44) |
| sros2 | cyclonedds | 5 | 4936 | 1.24 | 1.86 | 2.94 | 173.3 | 0.28 (0.14-0.32) |
| monitor | fastrtps | 5 | 4961 | 1.17 | 1.75 | 2.75 | 193.7 | 0.13 (0.08-0.24) |
| monitor | cyclonedds | 5 | 4992 | 1.06 | 1.55 | 2.14 | 21.6 | 0.02 (0.02-0.04) |
| guard+sros2 | fastrtps | 5 | 4902 | 1.64 | 2.33 | 3.34 | 71.5 | 0.42 (0.28-0.44) |
| guard+sros2 | cyclonedds | 5 | 4927 | 1.32 | 1.86 | 2.55 | 81.7 | 0.30 (0.23-0.32) |
| guard+monitor | fastrtps | 5 | 4978 | 1.19 | 1.73 | 2.66 | 210.9 | 0.06 (0.02-0.20) |
| guard+monitor | cyclonedds | 5 | 4991 | 1.12 | 1.59 | 2.35 | 7.2 | 0.04 (0.02-0.06) |
| sros2+monitor | fastrtps | 5 | 4918 | 1.67 | 2.34 | 3.12 | 40.0 | 0.40 (0.20-0.40) |
| sros2+monitor | cyclonedds | 5 | 4913 | 1.33 | 1.89 | 2.89 | 21.1 | 0.30 (0.28-0.48) |
| guard+sros2+monitor | fastrtps | 5 | 4895 | 1.58 | 2.19 | 3.16 | 60.6 | 0.40 (0.30-0.57) |
| guard+sros2+monitor | cyclonedds | 5 | 4935 | 1.25 | 1.79 | 2.87 | 81.1 | 0.26 (0.10-0.42) |
