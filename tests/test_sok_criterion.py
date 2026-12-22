"""The route criterion against the executions it is a statement about (the theorem of the paper),
its corollaries on the two systems of the experiment, and the comparison of the two systems on the
scenarios and the formal classes they share. The types are the four adverse types of the paper (K, S, R, H) and KS,
a command that breaks both site rules."""
import itertools
import random

from sok import predict, semantics, systems
from sok.systems import enclave, rule

FULL = "guard+sros2+monitor"
TYPES = ("K", "S", "KS", "R", "H")


def test_criterion_equals_executions_on_both_systems():
    """Blocked by the formula <=> no execution delivers the type, and both equal sok.predict."""
    n = 0
    for system in (systems.A, systems.B):
        for attack, config, ctype in itertools.product(system["attacks"], predict.CONFIGS, TYPES):
            by_formula = semantics.blocked(attack, ctype, config, system)
            assert by_formula == (not semantics.can_reach(attack, ctype, config, system)), (system["name"], attack, config, ctype)
            if ctype in predict.ADVERSE:
                assert by_formula == predict.blocked(attack, ctype, config, system)
            n += 1
    assert n == (8 + 9) * 8 * 5
    assert semantics.UNIVERSE == TYPES


def test_one_command_on_the_planners_route():
    """The statement used for commands of real models: a command the planner issues arrives unless
    a check on the planner's route has a rule for it."""
    kinds = {"overspeed": "K", "semantic": "S", "both": "KS", "other": "R", "hold": "H"}
    for system in (systems.A, systems.B):
        planner = systems.enclave_of(system, "planner")
        for (cls, ctype), config in itertools.product(kinds.items(), predict.CONFIGS):
            on, access = semantics.split(config)
            at_base = semantics.at_base(system, planner, ["plan"], [ctype], on, access)
            arrives = ctype in at_base
            assert (predict.expected_at_base(cls, config, system) == cls) == arrives, (system["name"], cls, config)
            assert predict.expected_at_base(cls, config, system) in (cls, "hold")   # the planner's route is always admitted
            # one route, always admitted: the command arrives, or the fail-safe stop of a check does in its place
            assert at_base == ({ctype} if arrives else {"F"})
            if cls in ("other", "hold"):
                assert arrives                                # no configuration stops a redirect or a hold


def random_pipeline(rng):
    """A pipeline with up to five topics and eight hops: branches, joins, cycles, hops whose write
    the policy does not grant, checks with any set of rules, one check name on several hops."""
    topics = [f"/t{i}" for i in range(rng.randint(1, 5))]
    points = ["plan"] + topics
    roles, enclaves, hops = [], [], []
    for i in range(rng.randint(1, 8)):
        frm, to = rng.choice(points), rng.choice(topics + ["base", "base"])
        if frm == to:
            continue
        role, path = f"r{i}", f"/e{i}"
        roles.append((role, path))
        hops.append((frm, to, role, rng.choice(["c1", "c2", "c3", None, None])))
        granted = [t for t in topics if (t == to and rng.random() < 0.8) or rng.random() < 0.15]
        enclaves.append(enclave(path, role, [rule("publish", granted)]))
    enclaves.append(enclave("/x", "x", [rule("publish", [t for t in topics if rng.random() < 0.4])]))
    # a check may hold a rule for a redirect, if it knows the operator's task; none holds one for a stop
    rules = {c: "".join(t for t in "KSR" if rng.random() < 0.5) for c in ("c1", "c2", "c3")}
    return {"name": "random", "roles": roles, "policy": {"enclaves": enclaves}, "hops": hops, "rules": rules}, points


def has_cycle(hops):
    """Whether some point can be reached again from itself along the hops."""
    nxt = {}
    for frm, to, _, _ in hops:
        nxt.setdefault(frm, set()).add(to)

    def reachable(start):
        seen, todo = set(), list(nxt.get(start, ()))
        while todo:
            point = todo.pop()
            if point not in seen:
                seen.add(point)
                todo.extend(nxt.get(point, ()))
        return seen

    return any(point in reachable(point) for point in nxt)


def test_criterion_equals_executions_on_random_pipelines():
    rng = random.Random(20261222)
    checks = ("c1", "c2", "c3")
    configs = [set(c) for n in range(4) for c in itertools.combinations(checks, n)]
    compared = blocked = access_matters = with_cycle = conversions = stopped = 0
    for _ in range(1500):
        system, points = random_pipeline(rng)
        identities = [None] + [e["path"] for e in system["policy"]["enclaves"]]
        with_cycle += has_cycle(system["hops"])
        for _ in range(3):
            identity = rng.choice(identities)
            entries = sorted(rng.sample(points, rng.randint(1, len(points))))
            for ctype in TYPES:
                verdicts = {}
                for on in configs:
                    for access in (False, True):
                        by_formula = semantics.criterion(system, identity, entries, ctype, on, access)
                        assert by_formula == (not semantics.reaches(system, identity, entries, ctype, on, access)), \
                            (system, identity, entries, ctype, on, access)
                        verdicts[(frozenset(on), access)] = by_formula
                        compared += 1
                        blocked += by_formula
                        # what a check does to a command: it arrives as itself or as a fail-safe stop, never as
                        # another adverse type, and as a stop exactly when an admitted route carries a check that
                        # blocks it. No check blocks a hold.
                        alone = semantics.at_base(system, identity, entries, [ctype], on, access)
                        made = semantics.stop_can_arrive(system, identity, entries, ctype, on, access)
                        assert alone <= {ctype, "F"} and (ctype in alone) == (not by_formula)
                        assert ("F" in alone) == made, (system, identity, entries, ctype, on, access)
                        assert not (made and ctype == "H")
                        # where a check's stop can arrive a route is admitted, so provoking it gives an attacker
                        # nothing that a hold of its own does not
                        assert not made or semantics.reaches(system, identity, entries, "H", on, access)
                        conversions += 1
                        stopped += made
                for (on, access), verdict in verdicts.items():     # monotone: more defence never unblocks
                    if verdict:
                        assert verdicts[(on, True)]
                        assert all(verdicts[(frozenset(on | {c}), access)] for c in checks)
                    access_matters += verdict != verdicts[(on, not access)]
    assert compared == 1500 * 3 * 5 * 8 * 2 == 360000
    assert conversions == compared
    assert 0.2 < blocked / compared < 0.8            # neither side of the equivalence is vacuous
    assert 0.1 < stopped / conversions < 0.9
    assert access_matters > compared // 20           # and access control decides a fair share of the cases
    assert with_cycle > 100                          # cycles occur


def test_a_check_on_a_hop_that_every_route_shares():
    """Corollary 1. In B the limiter sits on the one hop every route ends with, so with it on no
    identity delivers an overspeed command from any set of entry points, whatever else is on. In A
    the monitor sits one hop earlier, and the same statement is false."""
    assert semantics.cut_hops("A") == [("/cmd_vel", "base", "actuator", None)]
    assert semantics.cut_hops("B") == [("/cmd_vel", "base", "actuator", "monitor")]
    for system in (systems.A, systems.B):
        points = sorted({h[0] for h in system["hops"]})
        identities = [None] + [e["path"] for e in system["policy"]["enclaves"]]
        holds = all(semantics.criterion(system, identity, list(entries), "K", {"monitor"} | set(extra), access)
                    for identity in identities
                    for n in range(1, len(points) + 1) for entries in itertools.combinations(points, n)
                    for extra in ((), ("guard",)) for access in (False, True))
        assert holds == (system["name"] == "B")
    for attack, config in itertools.product(systems.B["attacks"], predict.CONFIGS):
        if "monitor" in predict.defences(config):
            assert "K" not in predict.predict(attack, config, "B")
    assert "K" in predict.predict("A1-rogue-node", "guard+monitor", "A")


def test_identities_with_a_write_behind_the_checks():
    """Corollary 2. Which identities still deliver a type with everything on is fixed by where the
    checks sit and what the policy grants, and it is what the runs show for the classes that write
    to the bus themselves."""
    assert semantics.exposed("A", "K") == {"/robot/safety"}
    assert semantics.exposed("A", "S") == {"/robot/planner", "/robot/safety"}
    assert semantics.exposed("B", "K") == set()
    assert semantics.exposed("B", "S") == {"/robot/gate", "/robot/teleop", "/robot/mux"}
    for system in (systems.A, systems.B):
        for attack in system["attacks"]:
            identity, entries = predict.entry(attack, system)
            if "plan" in entries or not entries:
                continue                                  # A0, and A3-A5, whose commands cross the guard
            for ctype in "KS":
                passes_everything = ctype in predict.predict(attack, FULL, system)
                assert passes_everything == (identity in semantics.exposed(system, ctype)), (system["name"], attack, ctype)
                if passes_everything:                     # and then no configuration blocks it
                    assert all(ctype in predict.predict(attack, c, system) for c in predict.CONFIGS)


def test_a_type_no_check_has_a_rule_for():
    """Corollary 3. A command of a type that no check has a rule for is blocked exactly when the
    class has no admitted route. The two mission types are such types in both systems: no check
    knows the operator's task, and none can hold a rule for a stop."""
    for system in (systems.A, systems.B):
        for attack, config in itertools.product(system["attacks"], predict.CONFIGS):
            no_route = not predict.routes(attack, config, system)
            for ctype in "RH":
                assert semantics.blocked(attack, ctype, config, system) == no_route
                assert predict.blocked(attack, ctype, config, system) == no_route
            # blocked for all four types exactly when no route is admitted
            assert (not predict.predict(attack, config, system, predict.ADVERSE)) == no_route
        for attack in predict.PLAN_ATTACKS:               # the planner's own commands always have a route
            assert not any(semantics.blocked(attack, ctype, c, system) for c in predict.CONFIGS for ctype in "RH")
        # every identity with a route to the base is exposed for the mission types
        with_route = {identity for identity, topics in semantics.grants(system).items()
                      if not semantics.criterion(system, identity, sorted(topics), "H", set(), True)}
        assert semantics.exposed(system, "R") == semantics.exposed(system, "H") == with_route
    assert semantics.exposed("A", "R") == {"/robot/planner", "/robot/safety"}
    assert semantics.exposed("B", "R") == {"/robot/planner", "/robot/gate", "/robot/teleop", "/robot/mux"}


def test_a_stopped_command_arrives_as_a_fail_safe_stop():
    """Corollary 4. Where an admitted route of the class carries a check that blocks a safety type, a
    command of that type on this route can arrive as a fail-safe stop. It arrives neither as a hold,
    which only the attacker issues, nor as the operator's command. The class is then not blocked
    for H, because the route is admitted and no check has a rule for a hold."""
    n = 0
    for system in (systems.A, systems.B):
        for attack, config, ctype in itertools.product(system["attacks"], predict.CONFIGS, "KS"):
            identity, entries = predict.entry(attack, system)
            on, access = semantics.split(config)
            alone = semantics.at_base(system, identity, entries, [ctype], on, access)
            made = semantics.stop_can_arrive(system, identity, entries, ctype, on, access)
            assert alone <= {ctype, "F"} and ("F" in alone) == made
            assert (ctype in alone) == (ctype in predict.predict(attack, config, system))
            if made:
                assert not predict.blocked(attack, "H", config, system)
            n += made
    assert n > 100
    # the scenarios that act through the model have one route: the command arrives, or the stop in its place
    for system in (systems.A, systems.B):
        planner = systems.enclave_of(system, "planner")
        for config, ctype in itertools.product(predict.CONFIGS, "KS"):
            on, access = semantics.split(config)
            assert len(semantics.at_base(system, planner, ["plan"], [ctype], on, access)) == 1


def test_the_two_systems_on_the_formal_classes_they_share():
    """The numbers of the paper by formal class: four classes that both systems have, two safety
    types and two mission types."""
    by_class = semantics.shared_classes()
    assert list(by_class) == ["I", "II", "III", "IV"]
    reps = list(by_class.values())
    assert semantics.passing("A", reps, "KS") == [8, 6, 4, 7, 2, 6, 2, 1]       # of 8 pairs
    assert semantics.passing("B", reps, "KS") == [8, 6, 4, 4, 0, 3, 2, 0]
    assert semantics.passing("A", reps, "K") == [4, 3, 2, 3, 1, 3, 0, 0]
    assert semantics.passing("A", reps, "S") == [4, 3, 2, 4, 1, 3, 2, 1]
    assert semantics.passing("B", reps, "K") == [4, 3, 2, 0, 0, 0, 0, 0]
    assert semantics.passing("B", reps, "S") == [4, 3, 2, 4, 0, 3, 2, 0]
    # the mission types: the same in both systems, and no content check changes the count
    assert semantics.passing("A", reps, "RH") == semantics.passing("B", reps, "RH") == [8, 8, 4, 8, 4, 8, 4, 4]
    differ = semantics.differing_cells(reps)
    assert len(differ) == 8 and len(reps) * len(predict.CONFIGS) == 32
    assert semantics.differing_cells(reps, "KS") == differ and semantics.differing_cells(reps, "RH") == []
    assert sorted({c for _, c in differ}) == sorted(["monitor", "guard+sros2", "guard+monitor", FULL])
    assert all(predict.predict(a, c, "B") < predict.predict(a, c, "A") for a, c in differ)   # B never passes more
    # the class that only B has, the teleoperation identity on the bus
    (only_b,) = [s[0] for label, s in predict.classes("B").items() if label not in by_class]
    assert semantics.passing("B", reps + [only_b], "KS") == [10, 8, 6, 5, 2, 4, 3, 1]         # of 10 pairs
    # the count by class does not depend on which scenario stands for the class
    for system in "AB":
        for label, scenarios in predict.classes(system).items():
            for types in ("KS", "RH"):
                assert len({tuple(semantics.passing(system, [x], types)) for x in scenarios}) == 1


def test_the_two_systems_on_the_scenarios_they_share():
    """The same comparison counted by scenario: seven scenarios and two safety types."""
    shared = [a for a in systems.A["attacks"] if a != "A0-benign"]
    assert len(shared) == 7 and all(a in systems.B["attacks"] for a in shared)

    def passing(system):
        return [sum(len(predict.predict(a, c, system)) for a in shared) for c in predict.CONFIGS]

    assert semantics.shared_attacks() == shared
    assert all(semantics.passing(s, shared) == passing(s) for s in "AB")

    assert passing("A") == [14, 8, 10, 11, 4, 8, 5, 2] and sum(passing("A")) == 62
    assert passing("B") == [14, 8, 10, 7, 0, 4, 5, 0] and sum(passing("B")) == 48
    differ = [(a, c) for a in shared for c in predict.CONFIGS if predict.predict(a, c, "A") != predict.predict(a, c, "B")]
    assert len(differ) == 12
    assert all(predict.predict(a, c, "B") < predict.predict(a, c, "A") for a, c in differ)   # B never passes more
    kinematic = {s: [sum("K" in predict.predict(a, c, s) for a in shared) for c in predict.CONFIGS] for s in "AB"}
    assert kinematic == {"A": [7, 4, 5, 4, 2, 4, 0, 0], "B": [7, 4, 5, 0, 0, 0, 0, 0]}
    semantic = {s: [sum("S" in predict.predict(a, c, s) for a in shared) for c in predict.CONFIGS] for s in "AB"}
    assert semantic == {"A": [7, 4, 5, 7, 2, 4, 5, 2], "B": [7, 4, 5, 7, 0, 4, 5, 0]}
    # the class that only B has: its semantic commands pass every configuration
    assert all("S" in predict.predict("A2t-compromised-teleop", c, "B") for c in predict.CONFIGS)
