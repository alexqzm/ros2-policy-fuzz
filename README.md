# ros2-policy-fuzz

**Stateful fuzzing of ROS 2: do Fast DDS, Cyclone DDS and Zenoh enforce the same SROS 2 access control policy, and what happens to that policy after restarts, updates and expiry?**

> Status: research prototype. Stage 1 is done: an image with three rmw implementations, a probe node, a reference model for single events, oracles O1 and O2, and a hand-written corpus. Report: [docs/STAGE1.ru.md](docs/STAGE1.ru.md) (in Russian). Stage 2 is done: stateful scenarios for topics and services, attacker roles, a generator, and runs on Jazzy, Kilted and Lyrical. Report: [docs/STAGE2.ru.md](docs/STAGE2.ru.md) (in Russian). Sections 5 to 8 describe the method and the experiments as planned; the [roadmap](#10-roadmap) lists what already exists.

---

## Contents

1. [Motivation](#1-motivation)
2. [How an SROS 2 policy becomes implementation rules](#2-how-an-sros-2-policy-becomes-implementation-rules)
3. [What is known and what is missing](#3-what-is-known-and-what-is-missing)
4. [Research questions](#4-research-questions)
5. [Method: stateful scenarios and three oracles](#5-method-stateful-scenarios-and-three-oracles)
6. [Reference model of the policy](#6-reference-model-of-the-policy)
7. [Discrepancy classes](#7-discrepancy-classes)
8. [Experiment plan and metrics](#8-experiment-plan-and-metrics)
9. [Architecture of the prototype](#9-architecture-of-the-prototype)
10. [Roadmap](#10-roadmap)
11. [Security and responsible disclosure](#11-security-and-responsible-disclosure)
12. [Related work](#12-related-work)
13. [Glossary](#13-glossary)
14. [License and citation](#14-license-and-citation)

---

## 1. Motivation

ROS 2 runs robots, drones and industrial manipulators. Its nodes exchange commands and sensor data through a middleware: DDS, or Zenoh, which has had Tier 1 support since the Kilted release and is also available in Jazzy. SROS 2 protects this exchange. Each node has a certificate (its enclave), and an **access control policy** lists which node may publish to which topics, which topics it may subscribe to, and which services and actions it may call.

The policy is written once, in one file, in ROS 2 terms. It is enforced by different programs, and each of them reads it in its own way:

* For DDS, the `sros2` tool translates the policy with an XSLT template into `permissions.xml`, adds a `governance.xml` with the rules for the whole domain, and signs both files as the OMG DDS-Security standard requires. The built-in access control plugins of Fast DDS or Cyclone DDS enforce them.
* For Zenoh, the `zenoh_security_tools` utility translates the same policy into ACL rules in the configuration of the Zenoh session and router. Zenoh itself enforces them, with its own matching rules for key expressions and at other points of the network.

The result is a chain of translations, policy → artifacts → the access decision of an implementation, and the meaning can change at every link. The signature on `permissions.xml` proves that the file was issued by the holder of the key. It does not prove that the implementation will make the decisions that the author of the policy had in mind.

Such discrepancies have been found before, by hand and with model checking. In 2019, two were found in Fast-RTPS (the predecessor of Fast DDS): the permission check passed the arguments of `fnmatch` in the wrong order when it matched topics, and it did not check the partitions of remote participants ([White et al., 2019](https://arxiv.org/abs/1908.05310)). In 2022, model checking at the level of ROS 2 showed that revoked permissions stay in force: old signed permission files are never revoked, and a node that does not restart keeps its old permissions ([Deng et al., CCS 2022](https://dl.acm.org/doi/10.1145/3548606.3560681)). The second example matters for the method, because the bug appears **not on a single input but on a sequence of events** (permissions were issued, the policy changed, one node did not restart).

Existing ROS 2 and DDS fuzzers mostly look for crashes, hangs and sanitizer reports (section 3). An access control bug usually crashes nothing: a node simply receives a message that it should not have received. To notice this, an oracle has to know **what should have happened** under the policy.

The goal of this project is to **generate SROS 2 policies and stateful scenarios systematically (starts, restarts, name remapping, policy updates, expiry), run them on real ROS 2 nodes over Fast DDS, Cyclone DDS and Zenoh, and compare the actual message delivery with a reference model of the policy and between the implementations.**

## 2. How an SROS 2 policy becomes implementation rules

The details below were checked against the source code of `ros2/sros2` (as of November 2026) and `ros2/rmw_zenoh` (December 2026). They are the points where the meaning can diverge.

**The SROS 2 policy** (`policy.xsd`). A policy consists of enclaves. An enclave holds node profiles (`ns`, `node`), and a profile lists topics, services and actions with the qualifier `ALLOW` or `DENY` for publish and subscribe, request and reply, call and execute. Topic names have the type `Expression`, so they are not limited to exact names: the schema does not forbid wildcards. `~` can stand for the name of the node.

**Translation for DDS** (`templates/dds/permissions.xsl`):

* ROS 2 names are mapped by the rmw convention: publish and subscribe become `rt/<name>`, a service request `rq/<name>Request`, a reply `rr/<name>Reply`, and an action is split into five internal services and topics `_action/...`;
* a `deny_rule` with all prohibitions comes first, then an `allow_rule`, and `<default>DENY</default>` at the end;
* the validity period of the permissions is set by the `validity` element (`not_before`, `not_after`), one for the whole file;
* the file is signed with the key of the keystore's permissions CA.

Under the DDS-Security standard, the rules of one subject are checked in order and the first matching rule decides. Topics are matched as `fnmatch`-style patterns, and partitions are taken into account as well. In `fnmatch` without the `FNM_PATHNAME` flag, `*` also matches `/`.

**Translation for Zenoh** (`zenoh_security_tools/src/config_generator.cpp`):

* every topic or service name becomes a key expression `<domain_id>/<name without the leading />/*/*` (the last two segments are the type and the type hash), and expressions for the internal `@adv/...` queries are added separately;
* `~` is substituted by the function `check_name`, which replaces the first occurrence;
* the configuration sets `default_permission: deny` by default;
* Zenoh applies ACL rules to the `ingress` and `egress` flows of a particular session or router, not at the remote participant as DDS does.

In Zenoh key expressions, `*` matches exactly one path segment and does not cross `/`, while `**` matches any number of segments. The same pattern in a policy, for example `/robot/*`, can therefore mean different things after the two translations. Whether it does in practice, and what else differs, is for the experiment to show (hypotheses H1–H4 in section 7).

**Where the decision is made.** In DDS both participants check: during discovery and the handshake they exchange signed permission files and match them against the topics. In Zenoh the decision is made by the network node on which the ACL is configured. If a message can take another path (a direct connection between nodes without a router, a different session mode), the set of checks is different.

## 3. What is known and what is missing

### 3.1. Fuzzing ROS 2: strong at finding crashes, weak on semantic oracles

The project started from the idea of ROS 2 fuzzing "guided by state and callbacks". That line of work is already crowded.

* **RoboFuzz** ([Kim and Kim, ESEC/FSE 2022](https://gts3.org/assets/papers/2022/kim:robofuzz.pdf)): ROS 2 fuzzing with correctness oracles (violations of specifications and of physical laws, differences between the simulated and the real robot) and feedback from sensor inconsistency and control error. Some of the tests ran on real robots.
* **ROZZ** ([Xie et al., ICRA 2022](https://doi.org/10.1109/ICRA46639.2022.9811701)): inputs in several dimensions (user data, parameters, sensor messages), temporal mutation (messages are dropped, resent or reordered), and branch coverage across several nodes.
* **ROFER** ([Bai et al., ASPLOS 2024](https://dl.acm.org/doi/10.1145/3620665.3640425)): message-guided fuzzing with scheduling of the input dimensions.
* **R2D2** ([Shen et al., ISSTA 2024](https://dl.acm.org/doi/pdf/10.1145/3650212.3652111)): "Enhancing ROS System Fuzzing through Callback Tracing", the paper that the original idea was based on. Tracers in the RCL and rclcpp layers record the registration and execution of callbacks and the passing of messages. The feedback is built from callback sequences, latency and throughput instead of code coverage. It found 39 new bugs (24 in the ROS 2 runtime, 15 in applications) on Navigation2, TurtleBot3, Turtlesim and Autoware. The oracle is process crashes, ASan and TSan. The authors leave violations of timing constraints to future work, and the paper does not publish the source code.
* ROCF (the lifecycle of ROS 2 nodes), ros2_fuzz, RPFuzz and "Broken in Transit" (injection at the boundary between DDS and serialization) are described in the survey by [Yang et al., Applied Sciences 2026](https://www.mdpi.com/2076-3417/16/14/7250).

That survey of 92 works names these open problems: reaching deep states, controlling scheduling and replay, diagnosing failures, porting semantic oracles, and the lack of a shared benchmark. **It does not consider SROS 2 security or access control as a fuzzing target.** The review of software testing in robotics by [Chur et al., 2026](https://arxiv.org/abs/2602.02293) also lists fuzzers (RoboFuzz, ROZZ, PHYS-FUZZ, RVFuzzer, MDPFuzz and others), and none of them targets access control.

Another callback-guided fuzzer would add little to R2D2. The topic was therefore narrowed: state and callbacks remain part of the method (a scenario is a sequence of events, and the probes observe through callbacks), but the target is now **enforcement of the access control policy**, for which, to our knowledge, nobody has built semantic oracles yet.

### 3.2. Fuzzing DDS: the security configuration hardly changes

* **DDSFuzz** ([Ryu et al., ASE 2024](https://dl.acm.org/doi/10.1145/3691620.3695073), [code](https://github.com/SecThings/ddsfuzz)): differential fuzzing of Fast DDS, Cyclone DDS and OpenDDS that varies the network topology and QoS; 20 bugs, 7 CVEs. The paper also names security settings among the inputs. In the source code (`core/Fuzzer/lib/Fuzzer_SecurityUtility.cpp`, last commit in September 2025), however, `governance.xml` and `permissions.xml` are built from a fixed template: the random choice of protection flags is commented out, every protection kind is `NONE`, topics are listed by exact name, and there are no wildcards, partitions, validity periods or deny rules that overlap with allow rules. The oracle compares the behavior of the implementations and catches crashes. It does not look at access decisions.
* [Trend Micro, 2022](https://documents.trendmicro.com/assets/white_papers/wp-a-security-analysis-of-the-data-distribution-service-dds-protocol.pdf): a security analysis of DDS, fuzzing of the parsers, a series of CVEs in the implementations.
* In December 2026, three bugs in how Fast DDS parses its security files were published: an empty `not_after` ([CVE-2026-45094](https://osv.dev/vulnerability/CVE-2026-45094)) and an empty root element ([CVE-2026-45096](https://osv.dev/vulnerability/CVE-2026-45096)) in `permissions.xml`, and an empty `topic_expression` in `governance.xml` ([CVE-2026-45095](https://osv.dev/vulnerability/CVE-2026-45095)). Each of them leads to a null pointer dereference. These are crashes again. Such findings say nothing about what the parser decides on a file that is valid but tricky.
* The OMG interoperability test suite ([omg-dds/dds-rtps](https://github.com/omg-dds/dds-rtps), updated in December 2026) checks the exchange between implementations over RTPS but contains no DDS-Security tests.

### 3.3. Security analysis of SROS 2: by hand and on models

* [White et al., 2019](https://arxiv.org/abs/1908.05310): passive reconnaissance from the permission files that the handshake sends in the clear; along the way, two matching bugs were found in Fast-RTPS (swapped `fnmatch` arguments, unchecked partitions).
* [Deng et al., CCS 2022](https://dl.acm.org/doi/10.1145/3548606.3560681): a model of ROS 2 in CSP# and a check of six requirements with the PAT model checker. Among the vulnerabilities found: permission files can be replaced with old but signed versions, a node that is not restarted keeps its permissions, and the default settings sign messages without encrypting them. The model covers the talker and listener example with two nodes and two topics on Fast DDS; implementations are not compared.
* [Mayoral-Vilches, 2025](https://arxiv.org/abs/2506.15343): a thesis on offensive robot cybersecurity, including attacks on ROS 2 and DDS.

### 3.4. The gap

To our knowledge, nobody has checked systematically **whether the access decisions of different implementations agree with the SROS 2 policy**, especially on sequences of events, where bugs like those of the CCS 2022 paper appear. The arrival of a second, non-DDS way to enforce the policy (Zenoh, in Jazzy as well) makes the question more pressing: two independent programs now translate one policy into two different security models.

## 4. Research questions

* **RQ1.** Do the actual access decisions of Fast DDS, Cyclone DDS and Zenoh agree with the reference model of the SROS 2 policy on single events (start, publish, subscribe, call)? Which classes of discrepancy occur?
* **RQ2.** Which discrepancies appear only on sequences of events (policy update, restart of some of the nodes, expiry, name remapping), and how long do the sequences have to be?
* **RQ3.** Where does a discrepancy arise: in the translation of the policy (`sros2`, `zenoh_security_tools`), in the parsing of the artifacts or in the check at run time? Can the faulty link be identified automatically?
* **RQ4.** How much more effective is stateful scenario generation than the generation of independent policies and single events, measured by the number of classes found and the time to the first discrepancy?
* **RQ5.** How many discrepancies give excess access (the dangerous side) and how many give insufficient access (loss of availability), and which of them can be reached by an attacker who holds a valid certificate of another node?

## 5. Method: stateful scenarios and three oracles

### 5.1. Scenario

A scenario is a policy together with a sequence of events:

* **policy**: enclaves, node profiles, and rules for topics, services and actions, including wildcards, `~`, overlapping `ALLOW` and `DENY`, and namespaces;
* **events**: starting a probe with enclave E and name N; publishing to topic T; subscribing; calling a service; remapping a topic name or a namespace at start (`--ros-args -r`); restarting a node; issuing a new policy and regenerating the artifacts; replacing a permission file with an old signed version; shifting the validity period (`not_before` in the future, `not_after` in the past); changing the network mode (for Zenoh, through a router or directly).

The probe nodes are the same for all implementations: a general-purpose `rclpy` node that publishes messages with unique numbers and records in its subscription callbacks what it received, from whom and when. The state of the system is described by which nodes are running, with which version of the artifacts, and which pairs of nodes have already completed discovery and the handshake.

### 5.2. Generation

* **Policies** are generated from the grammar in `policy.xsd` with a focus on risky constructs: wildcards with `*`, `?`, `[...]`, `**`, nested namespaces, `~`, the same topics under `ALLOW` and `DENY` in different lists, empty and repeated elements.
* **Sequences of events** are generated with the state in mind: the next event is chosen from those that are possible in the current state (a node that is not running cannot be restarted), with priority for events that change the permissions of nodes already running.
* **Feedback** comes from the novelty of the observations, not from code coverage: a new vector of decisions (pair of nodes × topic × direction), a new discrepancy between implementations, a new handshake state. Code coverage of the security plugins is collected for the report.

### 5.3. Materialization and execution

A scenario is turned into real artifacts with the standard tools: `ros2 security create_keystore`, `create_enclave`, `create_permission` (or generation from the policy) and, for Zenoh, `zenoh_security_tools generate_configs`. Each scenario is then executed three times, once each on `rmw_fastrtps_cpp`, `rmw_cyclonedds_cpp` and `rmw_zenoh_cpp`, in an isolated network (a container or a network namespace), with `ROS_SECURITY_ENABLE=true` and `ROS_SECURITY_STRATEGY=Enforce` for DDS. To rule out accidental loss, every "not delivered" observation is confirmed by a repeated run that waits for discovery.

### 5.4. Oracles

* **O1, reference model.** For each event, the policy model (section 6) says whether the operation should succeed. A mismatch with what happened is a candidate bug.
* **O2, differential.** The implementations are compared with each other. This catches the cases in which the model itself may be wrong, and it separates a shared translation error from an error in one implementation.
* **O3, metamorphic.** Transformations that preserve the meaning of a policy must not change the decisions: consistent renaming of nodes and topics, splitting a profile in two, reordering lists, replacing a wildcard with an equivalent list, adding a rule for a topic that does not exist.

Crashes, hangs and sanitizer reports are recorded as a by-product but are not the goal.

### 5.5. Locating the faulty link

For every discrepancy, three checks determine the link at which it arose (RQ3): the generated artifacts are compared with those that the model expects (a translation error), the decision of the security plugin on these artifacts is obtained outside ROS 2 (a parsing or matching error), and the behavior is observed after all nodes have been restarted (an error that depends on state). The scenario is then minimized: events and rules are removed as long as the discrepancy remains.

## 6. Reference model of the policy

The model is an executable specification in Python that says, for a given policy and state, whether an operation is allowed. It is assembled from three sources, and every rule of the model refers to its source:

1. the meaning of the SROS 2 policy: the `policy.xsd` schema, the `sros2` documentation and the ROS 2 design documents on security;
2. the translation for DDS: the `permissions.xsl` template and the [OMG DDS-Security 1.2](https://www.omg.org/spec/DDS-SECURITY/1.2) standard (order of rules, pattern matching, partitions, validity period, default behavior);
3. the translation for Zenoh: `zenoh_security_tools` and the documentation of the Zenoh ACL (key expressions, `default_permission`, directions of flows).

Where the sources contradict each other or are silent, the model records an **ambiguity** with both readings and does not pick one. Discrepancies on ambiguities are counted separately: they are a question for the authors of the specification and the tools, not an implementation error.

For stateful events, the model keeps track of which version of the permissions each side sees, and it gives the expected behavior in two variants: "as security requires" (revocation takes effect as soon as the new policy is issued) and "as the documentation promises" (revocation takes effect after a restart). The difference between the two is a result in itself: it shows what a user can rely on.

## 7. Discrepancy classes

| Class | What happens | Severity |
|---|---|---|
| D1 | Excess access: the model denies, the implementation lets the message through | high |
| D2 | Insufficient access: the model allows, the implementation blocks | loss of availability |
| D3 | Leak through discovery: the exchange is denied, but the name of the node or topic, or the type, is visible to a node that has no access | medium |
| D4 | Stale permissions: after a new policy or a revocation, the node keeps its old permissions | high |
| D5 | Validity period: expired or not yet valid permissions are accepted | high |
| D6 | Difference in patterns and names: one expression in the policy is matched differently by different implementations | depends on the direction |
| D7 | Bypass of the enforcement point: the message takes a path on which nothing is checked | high |

Initial hypotheses (these are assumptions from reading the source code, not confirmed bugs):

* **H1.** After the translation for DDS, the wildcard `*` in a topic name matches nested names (`fnmatch` without `FNM_PATHNAME`); after the translation for Zenoh it does not (class D6).
* **H2.** The same topic under `ALLOW` and `DENY` in different profiles or lists gives a different outcome depending on the order of the rules after translation.
* **H3.** A repeated `~` in a name, and names with several namespace segments, are translated for Zenoh differently than for DDS.
* **H4.** Revocation of permissions without a restart behaves differently in Fast DDS, Cyclone DDS and Zenoh (class D4, an extension of the CCS 2022 results to three implementations).

## 8. Experiment plan and metrics

**Subjects.** ROS 2 Jazzy (LTS until May 2029) and Lyrical (LTS); `rmw_fastrtps_cpp`, `rmw_cyclonedds_cpp` and `rmw_zenoh_cpp` in the versions of the binary packages of each release. RTI Connext is not included because of its license.

**Baselines.**

* **B0**: the fixed talker and listener policy from the ROS 2 tutorial and single events (this is how security is tested today).
* **B1**: random policies from the grammar, single events, no state.
* **B2**: the full method without feedback from the novelty of the observations.
* **B3**: the full method (policies, stateful sequences, three oracles, feedback).

**Metrics.**

* the number of distinct discrepancy classes (after minimization and grouping by link), with D1, D4, D5 and D7 reported separately;
* the time to the first discrepancy of each class;
* the share of discrepancies found only on sequences of length 2 or more (the answer to RQ2);
* the share of discrepancies with a correctly identified link (RQ3, checked by hand);
* the share of false alarms: discrepancies explained by the loss of a message or by an ambiguity;
* code coverage of the access control plugins (for the report, not as a goal).

Each configuration is run at least five times with different seeds. Configurations are compared with the Mann–Whitney test and the Vargha–Delaney effect size, as recommended by the work on sound evaluation of fuzzing (section 12).

## 9. Architecture of the prototype

The files of the fuzzer:

```
ros2-policy-fuzz/
├── rpf/
│   ├── model.py            reference model of the policy and the list of ambiguities
│   ├── scenario.py         scenario format, construction of the SROS 2 policy
│   ├── execute.py          runs one scenario on one rmw: sros2, zenoh_security_tools, probes
│   ├── probe.py            general-purpose probe node on rclpy
│   ├── oracle.py           oracles O1 and O2
│   ├── cli.py              runs a corpus on the three rmw, network isolation, report
│   ├── stateful.py         stateful scenarios: format, execution, oracle
│   ├── gen_stateful.py     generator of stateful scenarios by attacker role
│   └── stateful_report.py  summary of the stateful runs
├── corpus/                 hand-written scenarios with single events
├── corpus_stateful/        hand-written stateful scenarios
├── docker/                 image based on ros:<distribution>-ros-base
├── scripts/                image build, generation of corpus/
├── tests/                  unit tests
└── docs/                   stage reports (in Russian)
```

The metamorphic oracle O3, minimization and locating the faulty link are not implemented yet (stage 3 of the roadmap).

A scenario is one JSON file and can be rerun on its own. The generator gives the same scenarios for the same seed. The stage reports list the package versions behind the results.

## 10. Roadmap

How to run it (more in the stage 1 report):

```bash
scripts/build_image.sh
python3 -m rpf.cli run corpus/*.json --out results --jobs 3
python3 -m rpf.cli report --out results
```

* **Stage 1 (done, [report](docs/STAGE1.ru.md) in Russian).** Docker image with ROS 2 Jazzy and three rmw implementations; probe node; materializer; reference model for single events; hand-written corpus for hypotheses H1–H3; oracles O1 and O2; CI.
* **Stage 2 (done, [report](docs/STAGE2.ru.md) in Russian).** Stateful sequences (restart, policy update, validity periods, old permission files) for topics and services; hypothesis H4; attacker roles and a scenario generator; runs on Kilted and Lyrical. Not built yet from the original plan: policy generation from the grammar, feedback from novelty, baselines B0–B2.
* **Stage 3.** Metamorphic oracle O3, minimization, locating the faulty link; full run of the experiments on Jazzy and Lyrical.
* **Stage 4.** Final report, disclosure of any findings, paper.

## 11. Security and responsible disclosure

Discrepancies of classes D1, D4, D5 and D7 can be vulnerabilities: a node with a valid certificate gets access that the policy did not give it. Therefore:

* confirmed bugs are reported to the maintainers privately, under the security policy of the project concerned (eProsima Fast DDS, Eclipse Cyclone DDS, Eclipse Zenoh, ROS 2), before any details are published;
* scenarios for such findings appear in the open repository only after a fix or after the disclosure period has ended;
* all experiments run in an isolated network with test keystores; the prototype does not contact other people's robots or ROS 2 networks.

## 12. Related work

**Fuzzing ROS and robots**

* S. Kim, T. Kim. RoboFuzz: Fuzzing Robotic Systems over Robot Operating System (ROS) for Finding Correctness Bugs. ESEC/FSE 2022. [PDF](https://gts3.org/assets/papers/2022/kim:robofuzz.pdf)
* K.-T. Xie, J.-J. Bai, Y.-H. Zou, Y.-P. Wang. ROZZ: Property-based Fuzzing for Robotic Programs in ROS. ICRA 2022. [DOI](https://doi.org/10.1109/ICRA46639.2022.9811701)
* J.-J. Bai, H.-X. Song, S.-M. Hu. Multi-Dimensional and Message-Guided Fuzzing for Robotic Programs in Robot Operating System (ROFER). ASPLOS 2024. [DOI](https://dl.acm.org/doi/10.1145/3620665.3640425)
* Y. Shen, J. Liu, Y. Xu, H. Sun, M. Wang, N. Guan, H. Shi, Y. Jiang. Enhancing ROS System Fuzzing through Callback Tracing (R2D2). ISSTA 2024. [PDF](https://dl.acm.org/doi/pdf/10.1145/3650212.3652111)
* M. Yang et al. A Survey of Fuzzing for ROS-Based Robotic Systems. Applied Sciences 16(14), 7250, 2026. [Article](https://www.mdpi.com/2076-3417/16/14/7250)
* N. Chur et al. Before Autonomy Takes Control: Software Testing in Robotics. 2026. [arXiv:2602.02293](https://arxiv.org/abs/2602.02293)

**DDS and ROS 2 security**

* D. Ryu et al. Differential Fuzzing for Data Distribution Service Programs with Dynamic Configuration (DDSFuzz). ASE 2024. [DOI](https://dl.acm.org/doi/10.1145/3691620.3695073), [code](https://github.com/SecThings/ddsfuzz)
* Trend Micro. A Security Analysis of the Data Distribution Service (DDS) Protocol. 2022. [PDF](https://documents.trendmicro.com/assets/white_papers/wp-a-security-analysis-of-the-data-distribution-service-dds-protocol.pdf)
* R. White, G. Caiazza, C. Jiang, X. Ou, Z. Yang, A. Cortesi, H. Christensen. Network Reconnaissance and Vulnerability Excavation of Secure DDS Systems. 2019. [arXiv:1908.05310](https://arxiv.org/abs/1908.05310)
* G. Deng et al. On the (In)Security of Secure ROS2. ACM CCS 2022. [DOI](https://dl.acm.org/doi/10.1145/3548606.3560681)
* V. Mayoral-Vilches. Offensive Robot Cybersecurity. Thesis, 2025. [arXiv:2506.15343](https://arxiv.org/abs/2506.15343)
* OMG. DDS Security, version 1.2. [Specification](https://www.omg.org/spec/DDS-SECURITY/1.2)
* OMG DDS Interoperability Tests. [github.com/omg-dds/dds-rtps](https://github.com/omg-dds/dds-rtps)
* Tools: [ros2/sros2](https://github.com/ros2/sros2), [ros2/rmw_zenoh](https://github.com/ros2/rmw_zenoh) (`zenoh_security_tools`)

**Evaluation of fuzzing**

* G. Klees, A. Ruef, B. Cooper, S. Wei, M. Hicks. Evaluating Fuzz Testing. ACM CCS 2018.
* M. Schloegel et al. SoK: Prudent Evaluation Practices for Fuzzing. IEEE S&P 2024.

## 13. Glossary

* **ROS 2**: a software platform for robots in which nodes exchange messages through topics, services and actions.
* **rmw**: the ROS 2 layer that connects a particular middleware (Fast DDS, Cyclone DDS, Zenoh).
* **DDS**: the OMG standard for publish–subscribe data exchange; DDS-Security extends it with authentication, access control and encryption.
* **SROS 2**: the security tools and conventions of ROS 2 (keystore, enclaves, policy).
* **Enclave**: the certificate, key and permission files with which a node is started.
* **Access control policy**: an SROS 2 file with `ALLOW` and `DENY` rules for topics, services and actions.
* **governance.xml, permissions.xml**: signed DDS-Security files that set the general protection rules of a domain and the permissions of one participant.
* **Zenoh ACL**: access rules for key expressions in the configuration of a Zenoh session or router.
* **Oracle**: a way to decide whether an observed behavior is a bug.
* **Stateful scenario**: a policy together with a sequence of events whose outcome depends on earlier events.

## 14. License and citation

The code and the documentation are released under the MIT license (see [LICENSE](LICENSE)).

If the project is useful in your work, you can cite the repository like this:

```
alexqzm. ros2-policy-fuzz: fuzzing the enforcement of SROS 2 access control policies in Fast DDS, Cyclone DDS and Zenoh. 2026.
https://github.com/alexqzm/ros2-policy-fuzz
```
